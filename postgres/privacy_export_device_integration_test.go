//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type deviceProjectionAllow struct{}

func (deviceProjectionAllow) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
}

func testPrivacyDeviceProjectionPlans(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var server string
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),count(*) FROM webauthn.credentials`).Scan(&server, &count); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s native credentials=%d; synthetic additional corpus has 19000 dense,255 boundary,3 sparse,100 foreign plus900 unrelated credentials, both enrollment origins and nullable signup parents; warm isolated incremental queries, not whole-request or production latency", server, count)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	types := pgtype.NewMap()
	for _, query := range []struct{ name, sql, index string }{
		{"current", privacyDeviceCurrentSQL, "webauthn_subject_credentials"},
		{"standalone", privacyDeviceStandaloneSQL, "webauthn_standalone_registrations"},
		{"passkey", privacyDevicePasskeySQL, "webauthn_passkey_registration_subjects"},
	} {
		for _, tc := range []struct {
			name, tenant, user           string
			current, standalone, passkey int
		}{
			{"dense-overflow", "plan-a", "dense", 256, 256, 256},
			{"exact-boundary", "plan-a", "boundary", 255, 128, 127},
			{"sparse", "plan-a", "sparse", 3, 1, 2},
			{"foreign", "plan-b", "dense", 100, 50, 50},
			{"missing", "plan-a", "absent", 0, 0, 0},
		} {
			t.Run("plan-"+query.name+"-"+tc.name, func(t *testing.T) {
				values := make([][]byte, 3)
				for i, arg := range []any{tc.tenant, tc.user, int32(privacyDeviceMaximumRows + 1)} {
					oid := uint32(25)
					if i == 2 {
						oid = 23
					}
					encoded, err := types.Encode(oid, 1, arg, nil)
					if err != nil {
						t.Fatal(err)
					}
					values[i] = encoded
				}
				nativeQuery := func(sql string) pgx.Rows {
					return pgx.RowsFromResultReader(types, conn.Conn().PgConn().ExecParams(ctx, sql, values, []uint32{25, 25, 23}, []int16{1, 1, 1}, nil))
				}
				expected := tc.current
				if query.name == "standalone" {
					expected = tc.standalone
				}
				if query.name == "passkey" {
					expected = tc.passkey
				}
				t.Logf("SQL=%s; native bindings=%T,%T,int32; OIDs=text/text/int4 formats=binary/binary/binary; expected_rows=%d", query.sql, tc.tenant, tc.user, expected)
				for sample := range 3 {
					started := time.Now()
					rows := nativeQuery(query.sql)
					returned := 0
					for rows.Next() {
						returned++
					}
					rows.Close()
					if rows.Err() != nil || returned != expected {
						t.Fatal("exact native query cardinality", returned, rows.Err())
					}
					t.Logf("sample=%d returned=%d native_client_elapsed=%s", sample, returned, time.Since(started))
					planRows := nativeQuery("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + query.sql)
					var plan []byte
					if !planRows.Next() {
						t.Fatal("missing executed plan", planRows.Err())
					}
					if err := planRows.Scan(&plan); err != nil {
						t.Fatal(err)
					}
					planRows.Close()
					if planRows.Err() != nil {
						t.Fatal(planRows.Err())
					}
					var decoded []struct {
						Plan map[string]any `json:"Plan"`
					}
					if err := json.Unmarshal(plan, &decoded); err != nil || len(decoded) != 1 {
						t.Fatal(err)
					}
					indexes := map[string]bool{}
					t.Logf("sample=%d plan=%s", sample, plan)
					inspectPrivacyDevicePlan(t, decoded[0].Plan, indexes)
					if !indexes[query.index] {
						t.Fatal("normal planner lost bounded subject access", query.index)
					}
					if query.name != "current" && expected > 0 && (!indexes["credentials_pkey"] || !indexes["commands_pkey"]) {
						t.Fatal("retained candidate joins were not exact primary lookups", indexes)
					}
				}
			})
		}
	}
	for _, tc := range []struct {
		subject string
		fails   bool
		rows    int
	}{{"dense", true, 0}, {"boundary", false, 128}, {"sparse", false, 1}, {"absent", false, 0}} {
		data, err := readProjectionDeviceFixture(ctx, pool.Raw(), "plan-a", tc.subject)
		if tc.fails {
			if err == nil || data != nil {
				t.Fatal("dense complete-subject overflow became partial data")
			}
			continue
		}
		var rows []map[string]string
		if len(data) > 0 && json.Unmarshal(data, &rows) != nil {
			t.Fatal("invalid canonical projection")
		}
		if err != nil || len(rows) != tc.rows {
			t.Fatal("whole native partition projection differs", tc.subject, len(rows), err)
		}
	}
}

func inspectPrivacyDevicePlan(t *testing.T, node map[string]any, indexes map[string]bool) {
	t.Helper()
	if relation, _ := node["Relation Name"].(string); relation == "credentials" || relation == "effects" || relation == "commands" || relation == "identity_command_id_claims" {
		if kind, _ := node["Node Type"].(string); kind == "Seq Scan" {
			t.Fatal("large native relation scanned outside its exact subject/key", relation)
		}
		if removed, _ := node["Rows Removed by Filter"].(float64); removed > 0 {
			t.Fatal("native query filtered unrelated rows", relation, removed)
		}
		condition, _ := node["Index Cond"].(string)
		// directory_id is a text domain. PostgreSQL may render its equality
		// operand as (tenant_id)::text without changing the indexed key.
		keys := strings.NewReplacer("(", "", ")", "", "::text", "").Replace(condition)
		if relation == "commands" {
			for _, key := range []string{"tenant_id =", "purpose =", "command_id =", "e.command_id"} {
				if !strings.Contains(keys, key) {
					t.Fatalf("command receipt access is not the complete correlated native tuple: missing %q in %s", key, condition)
				}
			}
		}
		if relation == "identity_command_id_claims" && !strings.Contains(keys, "command_id =") {
			t.Fatalf("claim access is not its exact global native command key: %s", condition)
		}
		if relation == "commands" || relation == "identity_command_id_claims" {
			if rows, _ := node["Actual Rows"].(float64); rows > 1 {
				t.Fatalf("native receipt/claim lookup returned more than one row per candidate: %s rows=%v", relation, rows)
			}
			if loops, _ := node["Actual Loops"].(float64); loops > privacyDeviceMaximumRows+1 {
				t.Fatalf("native receipt/claim lookup exceeded the bounded candidate count: %s loops=%v", relation, loops)
			}
		}
	}
	if name, _ := node["Index Name"].(string); name != "" {
		indexes[name] = true
	}
	children, _ := node["Plans"].([]any)
	for _, child := range children {
		inspectPrivacyDevicePlan(t, child.(map[string]any), indexes)
	}
}

const deviceProjectionPlanFixtureSQL = `CREATE TEMP TABLE device_projection_corpus AS
 SELECT n,CASE WHEN n BETWEEN 19901 AND 20000 THEN 'plan-b' ELSE 'plan-a' END AS tenant,
 CASE WHEN n<=19000 OR n BETWEEN 19901 AND 20000 THEN 'dense'
 WHEN n<=19900 THEN 'background-'||(n%100)::text WHEN n<=20255 THEN 'boundary' ELSE 'sparse' END AS subject,
 CASE WHEN n BETWEEN 19901 AND 20000 THEN 'plan-foreign.example.com' ELSE 'plan.example.com' END AS rp,
 sha256(convert_to('device-'||n::text,'UTF8')) AS credential,
 decode(lpad(to_hex(n+1000000),32,'0'),'hex') AS command,
 rtrim(translate(encode(decode(lpad(to_hex(n+2000000),32,'0'),'hex'),'base64'),'+/','-_'),'=') AS ceremony,
 CASE WHEN n%2=0 THEN 'identity.passkey.register-verify' ELSE 'webauthn.register' END AS purpose
 FROM generate_series(1,20258) n;
INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT DISTINCT tenant,subject,'active',1 FROM device_projection_corpus;
INSERT INTO webauthn.relying_parties(rp_id,tenant_id) SELECT DISTINCT rp,tenant FROM device_projection_corpus;
INSERT INTO webauthn.user_handles(rp_id,user_handle,tenant_id,user_id)
 SELECT DISTINCT rp,sha256(convert_to(subject,'UTF8')),tenant,subject FROM device_projection_corpus;
CREATE TEMP TABLE device_projection_records AS SELECT *,
 jsonb_build_object('TenantID',tenant,'UserID',subject,'RPID',rp,'Version',1,'ID',encode(credential,'base64'),
 'UserHandle',encode(sha256(convert_to(subject,'UTF8')),'base64'),'PublicKey',repeat('c3lu',32),'Algorithm',-7,'Counter',0) AS record,
 jsonb_build_object('ID',ceremony,'Intent',jsonb_build_object('Kind','create','RPID',rp,'Context',jsonb_build_object('TenantID',tenant,'UserID',subject,'ActorID',CASE WHEN purpose='identity.passkey.register-verify' AND n%4<>0 THEN subject ELSE 'actor-a' END))) AS retained
 FROM device_projection_corpus;
INSERT INTO webauthn.credentials(rp_id,credential_id,tenant_id,user_id,user_handle,version,record)
 SELECT rp,credential,tenant,subject,sha256(convert_to(subject,'UTF8')),1,record FROM device_projection_records;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,purpose,decode(repeat('02',32),'hex'),1,decode('01','hex') FROM device_projection_records;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command,tenant,purpose,'committed',1,1,decode(repeat('01',16),'hex'),
 '2026-12-01 00:01:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00',
 1,'committed',decode('01','hex'),'2026-12-01 00:00:00+00' FROM device_projection_records;
INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential,anonymous_flow_id)
 SELECT rtrim(translate(encode(command,'base64'),'+/','-_'),'='),tenant,
 CASE WHEN purpose='identity.passkey.register-verify' AND n%4=0 THEN NULL ELSE subject END,
 CASE WHEN purpose='identity.passkey.register-verify' AND n%4<>0 THEN subject ELSE 'actor-a' END,purpose,
 CASE WHEN purpose='webauthn.register' THEN rtrim(translate(encode(sha256(credential),'base64'),'+/','-_'),'=') ELSE 'reference-'||n::text END,
 decode(repeat('02',32),'hex'),ceremony,retained,record,
 CASE WHEN purpose='identity.passkey.register-verify' AND n%4=0 THEN 'signup-'||n::text ELSE NULL END
 FROM device_projection_records;
-- Retained unrelated history shares the queried foreign tenant and each exact
-- purpose. A right hash join may scan the commands PK prefix despite its name;
-- these 200 lower-key rows must not become per-request discovery work even
-- when a merge join stops after the last requested command ID.
CREATE TEMP TABLE unrelated_device_command_history AS
 SELECT decode(lpad(to_hex(n+500000),32,'0'),'hex') AS command,
 CASE WHEN n%2=0 THEN 'identity.passkey.register-verify' ELSE 'webauthn.register' END AS purpose
 FROM generate_series(1,200) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,'plan-b',purpose,decode(repeat('02',32),'hex'),1,decode('01','hex') FROM unrelated_device_command_history;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command,'plan-b',purpose,'committed',1,1,decode(repeat('01',16),'hex'),
 '2026-12-01 00:01:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00','2026-12-01 00:00:00+00',
 1,'committed',decode('01','hex'),'2026-12-01 00:00:00+00' FROM unrelated_device_command_history;
ANALYZE webauthn.credentials; ANALYZE webauthn.user_handles; ANALYZE webauthn.relying_parties;
ANALYZE webauthn.effects; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;`

func deviceProjectionDatabase(t *testing.T) (context.Context, *database.Pool, *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	dsn := os.Getenv("WEBAUTHN_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if err != nil || config == nil || config.Host != "127.0.0.1" || os.Getenv("WEBAUTHN_TEST_DATA_DIRECTORY") == "" {
		t.Fatal("requires a task-owned loopback PostgreSQL fixture")
	}
	pool, err := database.New(ctx, database.Config{DSN: dsn, MaxConns: 4, SessionInit: func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET search_path=public; SET lock_timeout='5s'")
		return err
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	var directory string
	if err := pool.Raw().QueryRow(ctx, "SHOW data_directory").Scan(&directory); err != nil || filepath.Clean(directory) != filepath.Clean(os.Getenv("WEBAUTHN_TEST_DATA_DIRECTORY")) {
		t.Fatal("fixture does not belong to the supplied task directory", err)
	}
	for _, source := range []migrations.Source{
		kernel.LifecyclePositionMigrationSource{Base: kernel.MigrationSource{}, Version: 100},
		MigrationSource{}, PrivacyDeviceRegistrationMigrationSource{Version: 7}, PrivacyDevicePasskeyProvenanceMigrationSource{Version: 8},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install published native schema", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	for _, source := range []fs.FS{auditpg.Migrations(), outboxpg.Migrations(), lifecyclepg.Migrations()} {
		files, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			wire, err := fs.ReadFile(source, file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
				t.Fatal("install real command audit/lifecycle owners", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','user-a','active',1),('tenant-b','user-a','active',1),('tenant-a','empty-user','active',1)`); err != nil {
		t.Fatal(err)
	}
	coordinator := kernel.CoordinatorConfig{MaximumDuration: 5 * time.Second, LeaseDuration: 30 * time.Second,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, TrackLifecyclePositions: true,
		QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: deviceProjectionAllow{}, PolicyVersion: 1}}
	store, err := New(pool, Config{Coordinator: coordinator, PolicyID: "device-projection-test", PolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool, store
}

func registerProjectionDevice(t *testing.T, ctx context.Context, store *Store, tenant, rp string, id []byte) {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rp
	service, err := webauthn.New(webauthn.Config{TenantID: identity.TenantID(tenant),
		RelyingParty: webauthn.RelyingParty{ID: rp, Name: "Synthetic native device", Origins: []string{origin}, Version: 1},
		ChallengeKey: key, MaximumDuration: 10 * time.Second}, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() webauthn.CeremonyContext {
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return webauthn.CeremonyContext{CommandID: command, TenantID: identity.TenantID(tenant), UserID: "user-a", ActorID: "actor-a", CorrelationID: "native-device-projection"}
	}
	options, err := service.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: fresh(), UserHandle: bytes.Repeat([]byte{7}, 32), Origin: origin})
	if err != nil {
		t.Fatal("real native registration options", err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("missing native ceremony")
	}
	var optionsJSON struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := options.TransferJSON(ctx, func(_ context.Context, wire []byte) error { return json.Unmarshal(wire, &optionsJSON) }); err != nil || optionsJSON.PublicKey.Challenge == "" {
		t.Fatal("native challenge transfer", err)
	}
	response := projectionRegistrationResponse(t, rp, origin, id, optionsJSON.PublicKey.Challenge)
	result, err := service.VerifyRegistration(ctx, webauthn.VerifyRegistrationRequest{Context: fresh(), CeremonyID: ceremony.ID, Origin: origin, Response: response, ExpectedVersion: 1})
	if err != nil {
		t.Fatal("real cryptographically verified native registration claim", err)
	}
	if _, ok := result.Credential(); !ok {
		t.Fatal("native registration did not acknowledge a committed credential")
	}
}

// A synthetic authenticator's none/ES256 fixture is the same selected public
// protocol profile as the existing adapter integration tests. No key is logged.
func projectionRegistrationResponse(t *testing.T, rp, origin string, id []byte, challenge string) []byte {
	t.Helper()
	head := func(major byte, n int) []byte {
		if n < 24 {
			return []byte{major<<5 | byte(n)}
		}
		if n < 256 {
			return []byte{major<<5 | 24, byte(n)}
		}
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
	text := func(s string) []byte { return append(head(3, len(s)), s...) }
	bstr := func(b []byte) []byte { return append(head(2, len(b)), b...) }
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}, bstr(key.X.FillBytes(make([]byte, 32)))...)
	cose = append(cose, 0x22)
	cose = append(cose, bstr(key.Y.FillBytes(make([]byte, 32)))...)
	rpDigest := sha256.Sum256([]byte(rp))
	auth := append(append([]byte{}, rpDigest[:]...), 0x45)
	auth = binary.BigEndian.AppendUint32(auth, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(id)))
	auth = append(append(auth, id...), cose...)
	att := append([]byte{0xa3}, text("fmt")...)
	att = append(att, text("none")...)
	att = append(att, text("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, text("authData")...)
	att = append(att, bstr(auth)...)
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": origin, "crossOrigin": false})
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(att)}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func readProjectionDeviceFixture(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenant, user string) ([]byte, error) {
	currentRows, err := db.Query(ctx, privacyDeviceCurrentSQL, tenant, user, int32(privacyDeviceMaximumRows+1))
	if err != nil {
		return nil, err
	}
	current, err := readPrivacyDeviceCurrent(currentRows)
	if err != nil {
		return nil, err
	}
	standaloneRows, err := db.Query(ctx, privacyDeviceStandaloneSQL, tenant, user, int32(privacyDeviceMaximumRows+1))
	if err != nil {
		return nil, err
	}
	standalone, err := readPrivacyDeviceOrigins(standaloneRows)
	if err != nil {
		return nil, err
	}
	passkeyRows, err := db.Query(ctx, privacyDevicePasskeySQL, tenant, user, int32(privacyDeviceMaximumRows+1))
	if err != nil {
		return nil, err
	}
	passkey, err := readPrivacyDeviceOrigins(passkeyRows)
	if err != nil {
		return nil, err
	}
	return encodePrivacyDeviceExportRows(current, standalone, passkey)
}

func TestPrivacyDeviceNativeProjection(t *testing.T) {
	ctx, pool, store := deviceProjectionDatabase(t)
	id := bytes.Repeat([]byte{8}, 32)
	registerProjectionDevice(t, ctx, store, "tenant-a", "a.example.com", id)
	registerProjectionDevice(t, ctx, store, "tenant-a", "b.example.com", id)
	registerProjectionDevice(t, ctx, store, "tenant-b", "foreign.example.com", id)
	got, err := readProjectionDeviceFixture(ctx, pool.Raw(), "tenant-a", "user-a")
	if err != nil {
		t.Fatal("native projection of actual committed registrations", err)
	}
	var rows []map[string]string
	if err := json.Unmarshal(got, &rows); err != nil || len(rows) != 2 || rows[0]["id"] >= rows[1]["id"] {
		t.Fatal("same credential target across native RPs was lost", err)
	}
	for _, row := range rows {
		if len(row) != 3 || row["kind"] != "webauthn" {
			t.Fatal("native projection exposed additional fields")
		}
	}
	repeated, err := readProjectionDeviceFixture(ctx, pool.Raw(), "tenant-a", "user-a")
	if err != nil || !bytes.Equal(got, repeated) {
		t.Fatal("unchanged real native claims changed portable device IDs/time", err)
	}
	for _, scope := range [][2]string{{"tenant-a", "empty-user"}, {"unknown", "user-a"}} {
		data, err := readProjectionDeviceFixture(ctx, pool.Raw(), scope[0], scope[1])
		if err != nil || data != nil {
			t.Fatal("exact native empty/foreign partition was not empty", err)
		}
	}
	var nativePosition uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT position FROM identity.lifecycle_positions WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&nativePosition); err != nil || nativePosition != 4 {
		t.Fatal("native writers did not establish the real lifecycle position", nativePosition, err)
	}
	// These are stored native codec/source-shape witnesses, not a claim that
	// this package re-proves passkey app admission or signup authentication.
	// The native participant tests own those producers; the public registration
	// above independently proves a real coordinator claim and commit here.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','passkey-only','active',1),('tenant-a','legacy-user','active',1)`); err != nil {
		t.Fatal(err)
	}
	storeDeviceProjectionOrigin(t, ctx, pool.Raw(), "tenant-a", "passkey-only", "identified.example.com", []byte("identified-native-fixture"), "identity.passkey.register-verify", false, true)
	storeDeviceProjectionOrigin(t, ctx, pool.Raw(), "tenant-a", "passkey-only", "signup.example.com", []byte("signup-native-fixture"), "identity.passkey.register-verify", true, true)
	if data, err := readProjectionDeviceFixture(ctx, pool.Raw(), "tenant-a", "passkey-only"); err != nil || data != nil {
		t.Fatal("complete identified/NULL-parent signup origins were not classified as the other owner", err)
	}
	for _, change := range []struct{ name, sql string }{
		{"missing committed receipt", `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE tenant_id='tenant-a' AND purpose='webauthn.register'`},
		{"wrong native version type", `UPDATE webauthn.effects SET after_credential=jsonb_set(after_credential,'{Version}','"1"') WHERE purpose='webauthn.register' AND tenant_id='tenant-a' AND user_id='user-a'`},
		{"contradictory subject", `UPDATE webauthn.effects SET after_credential=jsonb_set(after_credential,'{UserID}','"another-user"') WHERE purpose='webauthn.register' AND tenant_id='tenant-a' AND user_id='user-a'`},
		{"missing retained current", `UPDATE webauthn.effects SET after_credential=jsonb_set(after_credential,'{ID}','"bWlzc2luZy1uYXRpdmU="') WHERE purpose='webauthn.register' AND tenant_id='tenant-a' AND user_id='user-a'`},
		{"missing fingerprint provenance", `UPDATE webauthn.effects SET fingerprint=decode(repeat('03',32),'hex') WHERE purpose='webauthn.register' AND tenant_id='tenant-a' AND user_id='user-a'`},
	} {
		t.Run(change.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, change.sql); err != nil {
				t.Fatal(err)
			}
			if data, err := readProjectionDeviceFixture(ctx, tx, "tenant-a", "user-a"); err == nil || data != nil {
				t.Fatal("contradictory native facts became data or absence")
			}
		})
	}
	storeDeviceProjectionOrigin(t, ctx, pool.Raw(), "tenant-a", "legacy-user", "legacy.example.com", []byte("legacy-native-fixture"), "", false, true)
	if data, err := readProjectionDeviceFixture(ctx, pool.Raw(), "tenant-a", "legacy-user"); err == nil || data != nil {
		t.Fatal("unmapped retained current credential became absence")
	}
	if _, err := pool.Raw().Exec(ctx, deviceProjectionPlanFixtureSQL); err != nil {
		t.Fatal("populate bounded native-width query corpus", err)
	}
	testPrivacyDeviceProjectionPlans(t, ctx, pool)
	// This native projection boundary does not forge a cut or bypass Stage.
	// The public owner borrows only real Work; its full protected request is
	// separately exercised by the composing consumer, as for session exports.
}

func storeDeviceProjectionOrigin(t *testing.T, ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, tenant, user, rp string, id []byte, purpose string, signup, insertCurrent bool) {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	ceremonyID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	actor := identity.ActorID(user)
	if signup || purpose == "webauthn.register" {
		actor = "actor-a"
	}
	credential := webauthn.Credential{TenantID: identity.TenantID(tenant), UserID: identity.UserID(user), RPID: rp, ID: id, UserHandle: bytes.Repeat([]byte{7}, 32), Version: 1}
	after, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	ceremony := webauthn.CeremonyRecord{ID: string(ceremonyID), Version: 1, ChallengeDigest: [32]byte{1}, ExpiresAt: time.Now().UTC().Add(time.Minute),
		Intent: webauthn.CeremonyIntent{Context: webauthn.CeremonyContext{CommandID: ceremonyID, TenantID: credential.TenantID, UserID: credential.UserID, ActorID: actor}, Kind: "create", RPID: rp, RPVersion: 1, Origin: "https://" + rp, UserHandle: credential.UserHandle}}
	retained, err := json.Marshal(ceremony)
	if err != nil {
		t.Fatal(err)
	}
	if insertCurrent {
		if _, err := db.Exec(ctx, `INSERT INTO webauthn.relying_parties(rp_id,tenant_id) VALUES($1,$2);
 INSERT INTO webauthn.user_handles(rp_id,user_handle,tenant_id,user_id) VALUES($1,$3,$2,$4);
 INSERT INTO webauthn.credentials(rp_id,credential_id,tenant_id,user_id,user_handle,version,record) VALUES($1,$5,$2,$4,$3,1,$6::jsonb)`, pgx.QueryExecModeSimpleProtocol, rp, tenant, credential.UserHandle, user, id, string(after)); err != nil {
			t.Fatal("store real native credential codec shape", err)
		}
	}
	if purpose == "" {
		return
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(command))
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('02',32),'hex'),1,decode('01','hex'));
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,$2,$3,'committed',1,1,decode(repeat('01',16),'hex'),$4::timestamptz+interval '30 seconds',$4,$4,$4,1,'committed',decode('01','hex'),$4)`, pgx.QueryExecModeSimpleProtocol, raw, tenant, purpose, at); err != nil {
		t.Fatal("store native terminal receipt shape", err)
	}
	var flow any
	var parentUser any = user
	if signup {
		flow, parentUser = "native-signup-flow", nil
	}
	record := "passkey-native-reference"
	if purpose == "webauthn.register" {
		record = targetID(id)
	}
	if _, err := db.Exec(ctx, `INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,after_credential,anonymous_flow_id)
 VALUES($1,$2,$3,$4,$5,$6,decode(repeat('02',32),'hex'),$7,$8::jsonb,$9::jsonb,$10)`, string(command), tenant, parentUser, string(actor), purpose, record, string(ceremonyID), string(retained), string(after), flow); err != nil {
		t.Fatal("store native identified/signup participant source shape", err)
	}
}
