//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	identitypg "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// Test-only access-path witness, not an export reader or provenance admission.
// Signup's parent user_id is NULL; the actual verified Credential.UserID is
// retained in after_credential by the same native child as identified enrollment.
// LEFT JOIN preserves a missing terminal receipt instead of implying absence.
const devicePasskeyProvenancePlanSQL = `SELECT e.after_credential->>'UserID',e.user_id IS NULL,
 (extract(epoch FROM j.terminal_at)*1000000)::bigint
 FROM webauthn.effects e LEFT JOIN identity.commands j
 ON j.tenant_id=e.tenant_id AND j.purpose=e.purpose
 AND j.command_id=decode(translate(e.command_id,'-_','+/')||'==','base64')
 AND j.state='committed' AND j.terminal_class='committed'
 WHERE e.tenant_id=$1 AND ((e.after_credential->>'UserID') COLLATE "C")=$2
 AND e.purpose='identity.passkey.register-verify'
 ORDER BY e.command_id LIMIT $3::integer`

func TestPrivacyDevicePasskeyProvenancePopulatedMigrationPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	config, err := pgx.ParseConfig(os.Getenv("WEBAUTHN_TEST_DSN"))
	if err != nil || config == nil || config.Host != "127.0.0.1" || os.Getenv("WEBAUTHN_TEST_DATA_DIRECTORY") == "" {
		t.Fatal("requires a task-owned loopback WEBAUTHN_TEST_DSN and WEBAUTHN_TEST_DATA_DIRECTORY")
	}
	config.RuntimeParams["lock_timeout"] = "5s"
	config.RuntimeParams["statement_timeout"] = "0"
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var directory string
	if err := conn.QueryRow(ctx, "SHOW data_directory").Scan(&directory); err != nil || filepath.Clean(directory) != filepath.Clean(os.Getenv("WEBAUTHN_TEST_DATA_DIRECTORY")) {
		t.Fatal("connection does not belong to the supplied disposable fixture", err)
	}
	for _, source := range []migrations.Source{identitypg.MigrationSource{}, webauthnpg.MigrationSource{}, webauthnpg.PrivacyDeviceRegistrationMigrationSource{Version: 7}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("published native predecessor", err)
			}
		}
	}
	if _, err := conn.Exec(ctx, devicePasskeyProvenancePlanFixtureSQL); err != nil {
		t.Fatal("synthetic populated native-shape fixture", err)
	}
	snapshot := func() string {
		t.Helper()
		var digest string
		if err := conn.QueryRow(ctx, `SELECT md5(string_agg(digest,',' ORDER BY relation)) FROM (
 SELECT 'effects' AS relation,md5(string_agg(md5(row_to_json(e)::text),',' ORDER BY command_id)) AS digest FROM webauthn.effects e
 UNION ALL SELECT 'commands',md5(string_agg(md5(row_to_json(j)::text),',' ORDER BY command_id)) FROM identity.commands j
 ) retained`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := snapshot()
	cases := []struct {
		name, tenant, subject string
		count, anonymous      int
	}{
		{"dense", "native-tenant", "dense-subject", 65, 32},
		{"identified-sparse", "native-tenant", "sparse-subject", 1, 0},
		{"signup-null-parent", "native-tenant", "signup-subject", 1, 1},
		{"mixed-origins", "native-tenant", "mixed-subject", 2, 1},
		{"foreign", "foreign-tenant", "sparse-subject", 1, 0},
		{"missing", "native-tenant", "missing-subject", 0, 0},
		{"case-upper", "native-tenant", "Case-Subject", 1, 0},
		{"case-lower", "native-tenant", "case-subject", 1, 1},
		{"missing-terminal", "native-tenant", "missing-terminal-subject", 1, 0},
	}
	baseline := map[string][]byte{}
	for _, tc := range cases {
		for sample := range 3 {
			started := time.Now()
			baseline[tc.name] = explainDevicePasskeyProvenance(t, ctx, conn, tc.tenant, tc.subject)
			t.Logf("baseline case=%s sample=%d explain_client_elapsed=%s", tc.name, sample, time.Since(started))
		}
	}
	history, err := (webauthnpg.PrivacyDevicePasskeyProvenanceMigrationSource{Version: 8}).Load(ctx)
	if err != nil || len(history) != 1 || history[0].TransactionMode() != migrations.TransactionModeNone || history[0].DownSQL() != "" {
		t.Fatal("forward-only nontransactional provenance suffix", err)
	}
	started := time.Now()
	applyDeviceIndexWithActiveWriter(t, ctx, config, conn, history[0].UpSQL())
	t.Logf("concurrent provenance build duration=%s", time.Since(started))
	if got := snapshot(); got != before {
		t.Fatal("provenance index rewrote retained effects or command journal")
	}
	var valid, ready bool
	var bytes int64
	if err := conn.QueryRow(ctx, `SELECT i.indisvalid,i.indisready,pg_relation_size(i.indexrelid)
 FROM pg_index i WHERE i.indexrelid='webauthn.webauthn_passkey_registration_subjects'::regclass`).Scan(&valid, &ready, &bytes); err != nil || !valid || !ready {
		t.Fatal("concurrent provenance build did not leave a usable index", err)
	}
	var server string
	var effectsRows, effectsBytes int64
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),pg_relation_size('webauthn.effects') FROM webauthn.effects`).Scan(&server, &effectsRows, &effectsBytes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s effects_rows=%d effects_heap_bytes=%d index_bytes=%d; synthetic warm-cache isolated fixture; bindings=string,string,int32", server, effectsRows, effectsBytes, bytes)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := explainDevicePasskeyProvenance(t, ctx, conn, tc.tenant, tc.subject)
			var decoded []struct {
				Plan map[string]any `json:"Plan"`
			}
			if err := json.Unmarshal(plan, &decoded); err != nil || len(decoded) != 1 {
				t.Fatal("decode normal-planner evidence", err)
			}
			indexes := map[string]bool{}
			inspectDeviceRegistrationPlan(t, decoded[0].Plan, indexes)
			if !indexes["webauthn_passkey_registration_subjects"] {
				t.Fatal("normal planner did not use the exact passkey snapshot subject index")
			}
			if tc.count > 0 && !indexes["commands_pkey"] {
				t.Fatal("terminal provenance was not a bounded exact command lookup")
			}
			for sample := range 3 {
				started := time.Now()
				rows, err := conn.Query(ctx, devicePasskeyProvenancePlanSQL, tc.tenant, tc.subject, int32(65))
				if err != nil {
					t.Fatal(err)
				}
				count, anonymous := 0, 0
				for rows.Next() {
					var subject string
					var isAnonymous bool
					var at *int64
					if err := rows.Scan(&subject, &isAnonymous, &at); err != nil {
						t.Fatal(err)
					}
					if subject != tc.subject || (tc.name == "missing-terminal") != (at == nil) {
						t.Fatal("lost exact snapshot subject or hid missing terminal provenance")
					}
					if at != nil && *at != time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMicro() {
						t.Fatal("timestamp was not the retained committed receipt time")
					}
					if isAnonymous {
						anonymous++
					}
					count++
				}
				rows.Close()
				if rows.Err() != nil || count != tc.count || anonymous != tc.anonymous {
					t.Fatalf("exact identified/signup partition: rows=%d/%d anonymous=%d/%d err=%v", count, tc.count, anonymous, tc.anonymous, rows.Err())
				}
				t.Logf("sample=%d client_elapsed=%s rows=%d anonymous=%d", sample, time.Since(started), count, anonymous)
			}
			t.Logf("baseline=%s", baseline[tc.name])
			t.Logf("indexed=%s", plan)
		})
	}
}

func explainDevicePasskeyProvenance(t *testing.T, ctx context.Context, conn *pgx.Conn, tenant, subject string) []byte {
	t.Helper()
	var result []byte
	if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+devicePasskeyProvenancePlanSQL, tenant, subject, int32(65)).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

// Realistic native metadata shape only: no key, signature, credential ID or
// authentication data is needed to measure this subject-expression index.
const devicePasskeyProvenancePlanFixtureSQL = `CREATE TEMP TABLE provenance_fixture AS
 SELECT n,
 CASE WHEN n=54102 THEN 'foreign-tenant' ELSE 'native-tenant' END AS tenant,
 CASE WHEN n<=50000 THEN 'other-'||(n%1000)::text
 WHEN n<=54097 THEN 'dense-subject' WHEN n=54098 THEN 'sparse-subject'
 WHEN n=54099 THEN 'signup-subject' WHEN n<=54101 THEN 'mixed-subject'
 WHEN n=54102 THEN 'sparse-subject' WHEN n=54103 THEN 'Case-Subject'
 WHEN n=54104 THEN 'case-subject' ELSE 'missing-terminal-subject' END AS subject,
 (n<=54097 AND n%2=0 OR n IN (54099,54101,54104)) AS anonymous,
 decode(lpad(to_hex(n),32,'0'),'hex') AS command
 FROM generate_series(1,54105) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'identity.passkey.register-verify',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM provenance_fixture WHERE n<>54105;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command,tenant,'identity.passkey.register-verify','committed',1,1,decode(repeat('01',16),'hex'),
 '2026-12-01 00:01:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00',
 1,'committed',decode('01','hex'),'2026-12-01 00:00:00+00' FROM provenance_fixture WHERE n<>54105;
INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential,anonymous_flow_id)
 SELECT rtrim(translate(encode(command,'base64'),'+/','-_'),'='),tenant,CASE WHEN anonymous THEN NULL ELSE subject END,'native-service','identity.passkey.register-verify',
 'reference-'||n::text,decode(repeat('01',32),'hex'),rtrim(translate(encode(command,'base64'),'+/','-_'),'='),'{}'::jsonb,
 jsonb_build_object('TenantID',tenant,'UserID',subject,'RPID','fixture.example'),CASE WHEN anonymous THEN 'signup-'||n::text ELSE NULL END FROM provenance_fixture;
INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential)
 SELECT rtrim(translate(encode(decode(lpad(to_hex(n+60000),32,'0'),'hex'),'base64'),'+/','-_'),'='),tenant,subject,subject,'webauthn.register',
 rtrim(translate(encode(sha256(n::text::bytea),'base64'),'+/','-_'),'='),decode(repeat('01',32),'hex'),
 rtrim(translate(encode(command,'base64'),'+/','-_'),'='),'{}'::jsonb,jsonb_build_object('TenantID',tenant,'UserID',subject,'RPID','fixture.example') FROM provenance_fixture;
ANALYZE webauthn.effects;
ANALYZE identity.commands;`
