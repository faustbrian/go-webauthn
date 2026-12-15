//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypg "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// This is an access-path witness, not an activated export reader. A LEFT JOIN
// keeps missing terminal provenance observable instead of calling it absence.
// Native record_id is a credential-ID digest, not a unique device across RPs;
// retain every candidate with command_id only as an internal tie-breaker.
const deviceRegistrationCandidatePlanSQL = `SELECT e.record_id,
 (extract(epoch FROM j.terminal_at)*1000000)::bigint
 FROM webauthn.effects e LEFT JOIN identity.commands j
 ON j.tenant_id=e.tenant_id AND j.purpose=e.purpose
 AND j.command_id=decode(translate(e.command_id,'-_','+/')||'==','base64')
 AND j.state='committed' AND j.terminal_class='committed'
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.purpose='webauthn.register'
 ORDER BY e.record_id,e.command_id LIMIT $3::integer`

func TestPrivacyDeviceRegistrationPopulatedMigrationPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	config, err := pgx.ParseConfig(os.Getenv("WEBAUTHN_TEST_DSN"))
	if err != nil || config == nil || config.Host != "127.0.0.1" || os.Getenv("WEBAUTHN_TEST_DATA_DIRECTORY") == "" {
		t.Fatal("requires a task-owned loopback WEBAUTHN_TEST_DSN and WEBAUTHN_TEST_DATA_DIRECTORY")
	}
	// Concurrent DDL must be the sole statement. Supply the short lock timeout
	// at connection startup, not SET plus CREATE in an implicit transaction.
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
	for _, source := range []migrations.Source{identitypg.MigrationSource{}, webauthnpg.MigrationSource{}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("native predecessor", err)
			}
		}
	}
	if _, err := conn.Exec(ctx, deviceRegistrationPlanFixtureSQL); err != nil {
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
		count                 int
	}{
		{"dense", "native-tenant", "dense-subject", 65},
		{"sparse", "native-tenant", "sparse-subject", 1},
		{"missing", "native-tenant", "missing-subject", 0},
		{"foreign", "foreign-tenant", "sparse-subject", 2},
		{"same-target-distinct-registration", "native-tenant", "shared-target-subject", 2},
		{"missing-terminal", "native-tenant", "missing-terminal-subject", 1},
	}
	baseline := map[string][]byte{}
	for _, tc := range cases {
		for sample := range 3 {
			started := time.Now()
			baseline[tc.name] = explainDeviceRegistration(t, ctx, conn, tc.tenant, tc.subject)
			t.Logf("baseline case=%s sample=%d explain_client_elapsed=%s", tc.name, sample, time.Since(started))
		}
	}
	history, err := (webauthnpg.PrivacyDeviceRegistrationMigrationSource{Version: 7}).Load(ctx)
	if err != nil || len(history) != 1 || history[0].TransactionMode() != migrations.TransactionModeNone || history[0].DownSQL() != "" {
		t.Fatal("forward-only nontransactional suffix", err)
	}
	started := time.Now()
	applyDeviceIndexWithActiveWriter(t, ctx, config, conn, history[0].UpSQL())
	t.Logf("concurrent build duration=%s", time.Since(started))
	if got := snapshot(); got != before {
		t.Fatal("index migration rewrote retained effects or command journal")
	}
	var valid, ready bool
	var bytes int64
	if err := conn.QueryRow(ctx, `SELECT i.indisvalid,i.indisready,pg_relation_size(i.indexrelid)
 FROM pg_index i WHERE i.indexrelid='webauthn.webauthn_standalone_registrations'::regclass`).Scan(&valid, &ready, &bytes); err != nil || !valid || !ready {
		t.Fatal("concurrent build did not leave a usable index", err)
	}
	t.Logf("populated index bytes=%d", bytes)
	var server string
	var effectsRows, effectsBytes int64
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),pg_relation_size('webauthn.effects') FROM webauthn.effects`).Scan(&server, &effectsRows, &effectsBytes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s effects_rows=%d effects_heap_bytes=%d index_bytes=%d; synthetic warm-cache isolated fixture; bindings=string,string,int32", server, effectsRows, effectsBytes, bytes)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := explainDeviceRegistration(t, ctx, conn, tc.tenant, tc.subject)
			var decoded []struct {
				Plan map[string]any `json:"Plan"`
			}
			if err := json.Unmarshal(plan, &decoded); err != nil || len(decoded) != 1 {
				t.Fatal("decode normal-planner evidence", err)
			}
			indexes := map[string]bool{}
			inspectDeviceRegistrationPlan(t, decoded[0].Plan, indexes)
			if !indexes["webauthn_standalone_registrations"] {
				t.Fatal("normal planner did not use standalone subject partition index")
			}
			if tc.count > 0 && !indexes["commands_pkey"] {
				t.Fatal("terminal provenance was not a bounded exact command lookup")
			}
			for sample := range 3 {
				started := time.Now()
				rows, err := conn.Query(ctx, deviceRegistrationCandidatePlanSQL, tc.tenant, tc.subject, int32(65))
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				for rows.Next() {
					var id string
					var at *int64
					if err := rows.Scan(&id, &at); err != nil {
						t.Fatal(err)
					}
					if len(id) != 43 || (tc.name == "missing-terminal") != (at == nil) {
						t.Fatal("lost native target or hid missing terminal provenance")
					}
					if at != nil && *at != time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMicro() {
						t.Fatal("creation time was not the retained committed terminal timestamp")
					}
					count++
				}
				rows.Close()
				if rows.Err() != nil || count != tc.count {
					t.Fatalf("exact standalone candidate partition: rows=%d want=%d err=%v", count, tc.count, rows.Err())
				}
				t.Logf("sample=%d client_elapsed=%s rows=%d", sample, time.Since(started), count)
			}
			t.Logf("baseline=%s", baseline[tc.name])
			t.Logf("indexed=%s", plan)
		})
	}
}

func applyDeviceIndexWithActiveWriter(t *testing.T, ctx context.Context, config *pgx.ConnConfig, conn *pgx.Conn, sql string) {
	t.Helper()
	writer, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close(context.Background())
	tx, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	const writeSQL = `INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential)
 VALUES($1,'native-tenant','lock-probe','lock-probe','webauthn.register',
 rtrim(translate(encode(sha256('lock-probe'::bytea),'base64'),'+/','-_'),'='),
 decode(repeat('01',32),'hex'),$1,'{}'::jsonb,'{}'::jsonb)`
	first, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, writeSQL, string(first)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Exec(ctx, sql)
		done <- err
	}()
	// An existing writer makes the concurrent build expose its real waiting
	// phase. While it waits, another write in that transaction must still work.
	waiting, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := tx.Exec(waiting, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal("refresh this test session's progress observation", err)
		}
		var phase string
		err := tx.QueryRow(waiting, `SELECT phase FROM pg_stat_progress_create_index WHERE pid=$1`, int32(conn.PgConn().PID())).Scan(&phase)
		if err == nil && strings.HasPrefix(phase, "waiting for writers") {
			t.Logf("concurrent build phase=%s", phase)
			break
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("observe active concurrent build", err)
		}
		select {
		case err := <-done:
			t.Fatal("build did not retain the active-writer boundary", err)
		case <-waiting.Done():
			t.Fatal("concurrent build did not expose its writer wait", waiting.Err())
		case <-ticker.C:
		}
	}
	bounded, stop := context.WithTimeout(ctx, time.Second)
	started := time.Now()
	_, err = tx.Exec(bounded, writeSQL, string(second))
	stop()
	if err != nil {
		t.Fatal("concurrent migration blocked a native-shape effect write", err)
	}
	t.Logf("effect write while concurrent build waits=%s", time.Since(started))
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("concurrent populated index", err)
		}
	case <-ctx.Done():
		t.Fatal("concurrent index did not finish", ctx.Err())
	}
}

func explainDeviceRegistration(t *testing.T, ctx context.Context, conn *pgx.Conn, tenant, subject string) []byte {
	t.Helper()
	var result []byte
	if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+deviceRegistrationCandidatePlanSQL, tenant, subject, int32(65)).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func inspectDeviceRegistrationPlan(t *testing.T, node map[string]any, indexes map[string]bool) {
	t.Helper()
	if relation, _ := node["Relation Name"].(string); relation == "effects" || relation == "commands" {
		if kind, _ := node["Node Type"].(string); kind == "Seq Scan" {
			t.Fatalf("indexed proof scanned unrelated %s rows", relation)
		}
		if removed, _ := node["Rows Removed by Filter"].(float64); removed > 0 {
			t.Fatalf("indexed proof filtered unrelated %s rows: %v", relation, removed)
		}
	}
	if index, _ := node["Index Name"].(string); index != "" {
		indexes[index] = true
	}
	children, _ := node["Plans"].([]any)
	for _, child := range children {
		inspectDeviceRegistrationPlan(t, child.(map[string]any), indexes)
	}
}

// 50k unrelated rows, 4097 dense registrations, sparse/foreign/tied-target
// subjects and same-subject passkey effects exercise selectivity without users.
// No public keys, signatures, auth data or credential IDs are fixture inputs.
const deviceRegistrationPlanFixtureSQL = `CREATE TEMP TABLE device_fixture AS
 SELECT n,
 CASE WHEN n BETWEEN 54101 AND 54102 THEN 'foreign-tenant' ELSE 'native-tenant' END AS tenant,
 CASE WHEN n<=50000 THEN 'other-'||(n%1000)::text
 WHEN n<=54097 THEN 'dense-subject' WHEN n=54098 THEN 'sparse-subject'
 WHEN n<=54100 THEN 'shared-target-subject' WHEN n<=54102 THEN 'sparse-subject'
 ELSE 'missing-terminal-subject' END AS subject,
 CASE WHEN n IN (54099,54100) THEN 54099 ELSE n END AS target,
 decode(lpad(to_hex(n),32,'0'),'hex') AS command
 FROM generate_series(1,54103) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'webauthn.register',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM device_fixture WHERE n<>54103;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command,tenant,'webauthn.register','committed',1,1,decode(repeat('01',16),'hex'),
 '2026-12-01 00:01:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00',
 1,'committed',decode('01','hex'),'2026-12-01 00:00:00+00' FROM device_fixture WHERE n<>54103;
INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential)
 SELECT rtrim(translate(encode(command,'base64'),'+/','-_'),'='),tenant,subject,subject,'webauthn.register',
 rtrim(translate(encode(sha256(target::text::bytea),'base64'),'+/','-_'),'='),decode(repeat('01',32),'hex'),
 rtrim(translate(encode(command,'base64'),'+/','-_'),'='),'{}'::jsonb,'{}'::jsonb FROM device_fixture;
INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential)
 SELECT rtrim(translate(encode(decode(lpad(to_hex(n+60000),32,'0'),'hex'),'base64'),'+/','-_'),'='),tenant,subject,subject,'identity.passkey.register-verify',
 rtrim(translate(encode(sha256(target::text::bytea),'base64'),'+/','-_'),'='),decode(repeat('01',32),'hex'),
 rtrim(translate(encode(command,'base64'),'+/','-_'),'='),'{}'::jsonb,'{}'::jsonb FROM device_fixture;
ANALYZE webauthn.effects;
ANALYZE identity.commands;`
