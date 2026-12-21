//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5"
)

type securityKeyQueryTrace struct{ selected, ordinary atomic.Int32 }

func (trace *securityKeyQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == securityKeyAssertionCredentialSQL {
		trace.selected.Add(1)
	}
	if strings.HasPrefix(data.SQL, "SELECT before_credential,ceremony,actor_id,purpose FROM webauthn.effects") || strings.HasPrefix(data.SQL, "SELECT record FROM webauthn.credentials") {
		trace.ordinary.Add(1)
	}
	return ctx
}
func (*securityKeyQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Query-only fixture: these public-state projections exercise read shape and
// original retry input, not a signature verifier or an MFA completion service.
func TestSecurityKeyOriginalAssertionQueryPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	trace := &securityKeyQueryTrace{}
	pool, err := database.New(ctx, database.Config{DSN: IntegrationDSN(t), MaxConns: 2, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Tracer = trace; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	for _, source := range []migrations.Source{kernel.MigrationSource{}, MigrationSource{}, SecurityKeyMigrationSource{Version: 7}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err = pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	command, ceremonyID := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ"), "AgICAgICAgICAgICAgICAg"
	user, actor := identity.UserID("user-a"), identity.ActorID("transport")
	handle, id := bytes.Repeat([]byte{7}, 32), []byte("enrolled-key")
	protocol := webauthn.CeremonyContext{CommandID: identity.CommandID(ceremonyID), TenantID: "tenant-a", UserID: user, ActorID: actor, CorrelationID: "original"}
	ceremony := webauthn.CeremonyRecord{ID: ceremonyID, Intent: webauthn.CeremonyIntent{Context: protocol, Kind: "get", RPID: "example.com", RPVersion: 1, Origin: "https://example.com", UserHandle: handle, AllowedCredentials: [][]byte{id}}, Version: 1, ExpiresAt: time.Now().UTC().Add(time.Minute), ChallengeDigest: [32]byte{1}}
	before := webauthn.Credential{TenantID: "tenant-a", UserID: user, RPID: "example.com", ID: id, UserHandle: handle, PublicKey: []byte{1}, Algorithm: int32(webauthn.ES256), Counter: 3, Version: 3}
	current := before
	current.Counter, current.Version = 4, 4
	beforeWire, _ := json.Marshal(before)
	currentWire, _ := json.Marshal(current)
	ceremonyWire, _ := json.Marshal(ceremony)
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1);INSERT INTO webauthn.relying_parties(rp_id,tenant_id) VALUES('example.com','tenant-a')`); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO webauthn.user_handles(rp_id,user_handle,tenant_id,user_id) VALUES('example.com',$1,'tenant-a','user-a')`, handle); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO webauthn.credentials(rp_id,credential_id,tenant_id,user_id,user_handle,version,record) VALUES('example.com',$1,'tenant-a','user-a',$2,4,$3::jsonb)`, id, handle, string(currentWire)); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO webauthn.credentials(rp_id,credential_id,tenant_id,user_id,user_handle,version,record)
SELECT 'example.com',convert_to('noise-'||n::text,'UTF8'),'tenant-a','user-a',$1,4,
jsonb_set($2::jsonb,'{ID}',to_jsonb(encode(convert_to('noise-'||n::text,'UTF8'),'base64')))
FROM generate_series(1,20000) n`, handle, string(currentWire)); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,before_credential,after_credential,anonymous_flow_id)
SELECT CASE WHEN n=0 THEN $1 ELSE lpad(n::text,22,'0') END,'tenant-a',NULL,'transport','identity.mfa.security-key-assert-verify',$2::text,$3,$2::text,$4::jsonb,$5::jsonb,$6::jsonb,'original-flow' FROM generate_series(0,20000) n`, string(command), ceremonyID, []byte(strings.Repeat("d", 32)), string(ceremonyWire), string(beforeWire), string(currentWire)); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `ANALYZE webauthn.effects; ANALYZE webauthn.credentials`); err != nil {
		t.Fatal(err)
	}
	native := &Store{pool: pool, config: func() Config { return Config{Coordinator: kernel.CoordinatorConfig{MaximumDuration: time.Second}} }}
	var engine string
	if err = pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version')`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; effects/credentials primary keys each bound to at most one row; dense selected tenant/user; matching selected retry is one query; selected miss can use three reads including ordinary retained/current fallback", engine)
	lookup := webauthn.Lookup{Context: protocol, RPID: "example.com", CeremonyID: ceremonyID}
	lookup.Context.CommandID = command
	trace.selected.Store(0)
	trace.ordinary.Store(0)
	ordinary, err := native.LoadCredential(ctx, lookup, id)
	if err != nil || ordinary.Version != 4 || trace.selected.Load() != 0 || trace.ordinary.Load() != 2 {
		t.Fatal("ordinary passkey read acquired MFA lookup or changed current state", err)
	}
	t.Log("ordinary identified preauth lookup: 0 selected reads, 2 unchanged ordinary reads")
	var got webauthn.Credential
	for round := range 3 {
		started := time.Now()
		trace.selected.Store(0)
		trace.ordinary.Store(0)
		got, err = native.LoadSecurityKeyCredential(ctx, lookup, id)
		if err != nil || got.Version != 3 || got.Counter != 3 {
			t.Fatal("original assertion rebased onto current credential", err)
		}
		if trace.selected.Load() != 1 || trace.ordinary.Load() != 0 {
			t.Fatal("matching selected retry did not retain one-read ownership")
		}
		t.Logf("native original lookup round %d: %s", round+1, time.Since(started))
	}
	for name, change := range map[string]func(*webauthn.Lookup){"missing": func(q *webauthn.Lookup) { q.Context.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" }, "foreign-tenant": func(q *webauthn.Lookup) { q.Context.TenantID = "other" }, "wrong-user": func(q *webauthn.Lookup) { q.Context.UserID = "other" }, "wrong-actor": func(q *webauthn.Lookup) { q.Context.ActorID = "other" }, "wrong-ceremony": func(q *webauthn.Lookup) { q.CeremonyID = "AwMDAwMDAwMDAwMDAwMDAw" }} {
		t.Run(name, func(t *testing.T) {
			q := lookup
			change(&q)
			trace.selected.Store(0)
			trace.ordinary.Store(0)
			got, e := native.LoadSecurityKeyCredential(ctx, q, id)
			if e == nil && got.Version == 3 {
				t.Fatal("foreign original snapshot returned")
			}
			if trace.selected.Load() != 1 || trace.ordinary.Load() != 2 {
				t.Fatal("selected miss changed bounded three-read fallback", trace.selected.Load(), trace.ordinary.Load())
			}
		})
	}
	for _, q := range []webauthn.Lookup{lookup, {Context: webauthn.CeremonyContext{CommandID: "AwMDAwMDAwMDAwMDAwMDAw", TenantID: "tenant-a", UserID: user, ActorID: actor}, RPID: "example.com", CeremonyID: ceremonyID}} {
		args := []any{string(q.Context.CommandID), string(q.Context.TenantID), string(q.Context.ActorID), q.CeremonyID, string(q.Context.UserID), q.RPID, id}
		rows, err := pool.Raw().Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) "+securityKeyAssertionCredentialSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var line string
			if err = rows.Scan(&line); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			plan.WriteString(line + "\n")
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan.String(), "effects_pkey") || strings.Contains(plan.String(), "Seq Scan on effects") {
			t.Fatal("retry lookup lost its exact-command bound")
		}
		t.Logf("bindings: string,string,string,string,string,string,[]byte; effects=20001 credentials=20001; plan:\n%s", plan.String())
	}
	if _, err = pool.Raw().Exec(ctx, `DELETE FROM webauthn.credentials WHERE rp_id='example.com' AND credential_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if got, err = native.LoadSecurityKeyCredential(ctx, lookup, id); err == nil || got.Version != 0 {
		t.Fatal("removed protocol credential resurrected from retry history")
	}
}
