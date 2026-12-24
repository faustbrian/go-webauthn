//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// The real native writer registers each user's key and leaves one unconsumed
// ceremony; only lifecycle admission is fixture-owned.
func TestUserAnonymizeErasesWebAuthnStateAndAcknowledgesOnce(t *testing.T) {
	ctx, pool, _, store := nativeFixture(t)
	installUserAnonymizeKernel(t, ctx, pool)
	anonymizeExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','neighbor','active',1),('tenant-a','empty-user','active',1)`)
	original := registerAnonymizeTarget(t, ctx, store, "user-a", 1)
	registerAnonymizeTarget(t, ctx, store, "neighbor", 2)
	openAnonymizeCeremony(t, ctx, store, "user-a", 1)
	installUserAnonymizeConsumer(t, ctx, pool)
	config := userAnonymizeConfig(t)
	neighbor := webauthnRows(t, ctx, pool, "neighbor")

	scope := userAnonymizeAdmission(t, ctx, pool, "user-a", original, config)
	worker, err := webauthnpg.NewUserAnonymizeContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	// The lawful hold keeps every row and discloses no acknowledgement.
	before := webauthnRows(t, ctx, pool, "user-a")
	if held, err := worker.Contribute(ctx, scope, 1); err != nil || held.State != webauthnpg.UserAnonymizePending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("held anonymization did not stay pending", held.State, err)
	}
	if webauthnRows(t, ctx, pool, "user-a") != before {
		t.Fatal("held anonymization erased state")
	}
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant-a' AND user_id='user-a'`)
	// One row per call: a partial batch commits only progress.
	var result webauthnpg.UserAnonymizeResult
	calls := 0
	for result.State != webauthnpg.UserAnonymizeApplied {
		if calls++; calls > 16 {
			t.Fatal("erasure did not converge", result.State)
		}
		result, err = worker.Contribute(ctx, scope, 1)
		if err != nil || (result.State != webauthnpg.UserAnonymizePending && result.State != webauthnpg.UserAnonymizeApplied) || result.Held {
			t.Fatal("bounded erasure batch", result.State, err)
		}
		if result.State == webauthnpg.UserAnonymizePending && result.Acknowledgement.Valid() {
			t.Fatal("partial erasure disclosed an acknowledgement")
		}
	}
	if calls < 3 {
		t.Fatal("batches did not bound the erasure", calls)
	}
	var keyed, counted, ceremonies, liveEffects, effects, handles int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM webauthn.credentials WHERE tenant_id='tenant-a' AND user_id='user-a' AND (record->'PublicKey'<>'null'::jsonb OR record->>'Counter'<>'0' OR record->>'Algorithm'<>'0')),
 (SELECT count(*) FROM webauthn.credentials WHERE tenant_id='tenant-a' AND user_id='user-a' AND version=2 AND record->>'Version'='2'),
 (SELECT count(*) FROM webauthn.ceremonies WHERE tenant_id='tenant-a' AND (user_id='user-a' OR signup_user_id='user-a')),
 (SELECT count(*) FROM webauthn.effects WHERE tenant_id='tenant-a' AND user_id='user-a' AND (ceremony<>'{}'::jsonb OR COALESCE(after_credential,'{}'::jsonb)<>'{}'::jsonb)),
 (SELECT count(*) FROM webauthn.effects WHERE tenant_id='tenant-a' AND user_id='user-a'),
 (SELECT count(*) FROM webauthn.user_handles WHERE tenant_id='tenant-a' AND user_id='user-a')`).Scan(&keyed, &counted, &ceremonies, &liveEffects, &effects, &handles); err != nil {
		t.Fatal(err)
	}
	if keyed != 0 || counted != 1 || ceremonies != 0 || liveEffects != 0 || effects == 0 || handles != 1 {
		t.Fatal("erasure left personal state or dropped its tombstones", keyed, counted, ceremonies, liveEffects, effects, handles)
	}
	if webauthnRows(t, ctx, pool, "neighbor") != neighbor {
		t.Fatal("erasure touched another user")
	}
	wire, _ := result.Acknowledgement.MarshalBinary()
	replay, err := worker.Contribute(ctx, scope, 1)
	replayWire, _ := replay.Acknowledgement.MarshalBinary()
	if err != nil || replay.State != webauthnpg.UserAnonymizeApplied || !bytes.Equal(wire, replayWire) {
		t.Fatal("retry did not return the original acknowledgement", err)
	}
	status, err := worker.Status(ctx, scope)
	statusWire, _ := status.MarshalBinary()
	if err != nil || !bytes.Equal(wire, statusWire) {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := worker.ReadUserAnonymizeWebAuthnCompletion(ctx, tx, scope)
	readWire, _ := read.MarshalBinary()
	_ = tx.Rollback(ctx)
	if err != nil || !bytes.Equal(wire, readWire) {
		t.Fatal("completion source did not read the original acknowledgement", err)
	}
	record := result.Acknowledgement.Record()
	if record.ConsumerID != "webauthn" || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion < 4 {
		t.Fatal("acknowledgement shape", record.ConsumerID, record.Status, record.CheckpointVersion)
	}
	// A foreign scope proves nothing.
	foreign := scope
	foreign.UserID = "neighbor"
	if _, err := worker.Status(ctx, foreign); !errors.Is(err, webauthnpg.ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("foreign scope read another checkpoint", err)
	}
	// The retained checkpoint is immutable.
	if _, err := pool.Raw().Exec(ctx, `UPDATE webauthn.user_anonymizations SET erased=erased+1 WHERE tenant_id='tenant-a'`); err == nil {
		t.Fatal("completed checkpoint was rewritten")
	}

	// A user with no WebAuthn rows acknowledges not-applicable, never silence.
	empty := userAnonymizeAdmission(t, ctx, pool, "empty-user", original, config)
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant-a' AND user_id='empty-user'`)
	none, err := worker.Contribute(ctx, empty, 8)
	if err != nil || none.State != webauthnpg.UserAnonymizeNotApplicable || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("absent state did not acknowledge not-applicable", none.State, err)
	}
}

// A passkey-first signup's anonymous options effect names the prospective
// user only in its ceremony intent, and a discoverable assertion's anonymous
// effect only in its credential snapshot; both are erased, through the real
// signup participant and discoverable Store writers.
func TestUserAnonymizeErasesSignupAndDiscoverableEffects(t *testing.T) {
	ctx, pool, config, native := nativeFixture(t)
	installPasskeySignupHistory(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE participation_metadata(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	installUserAnonymizeKernel(t, ctx, pool, true)
	signup := &registrationStore{Store: native, pool: pool, config: config, signupFlow: "anonymize-signup-flow"}
	key, _ := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{61}, 32))
	rp := webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Signup", Origins: []string{"https://login.example.com"}, Version: 1}, ChallengeKey: key, MaximumDuration: 10 * time.Second}
	svc, err := webauthn.New(rp, webauthn.Dependencies{Store: signup})
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() webauthn.CeremonyContext {
		id, _ := identity.NewCommandID()
		return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "prospective-user", ActorID: "signup-service", CorrelationID: "anonymize-signup"}
	}
	handle, id := bytes.Repeat([]byte{62}, 32), bytes.Repeat([]byte{83}, 32)
	options, err := svc.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: fresh(), UserHandle: handle, Origin: "https://login.example.com", ResidentKeyRequired: true})
	if err != nil {
		t.Fatal("signup options", err)
	}
	record, _ := options.Ceremony()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	finish := webauthn.VerifyRegistrationRequest{Context: fresh(), CeremonyID: record.ID, Origin: "https://login.example.com", ExpectedVersion: 1,
		Response: registrationResponse(t, private, id, optionChallenge(t, ctx, options.TransferJSON), 0x45, 0)}
	if _, err := svc.VerifyRegistration(ctx, finish); err != nil {
		t.Fatal("signup finalization", err)
	}
	discoverable, err := webauthn.NewDiscoverable(rp, webauthn.Dependencies{Store: native})
	if err != nil {
		t.Fatal(err)
	}
	anonymous := func() webauthn.CeremonyContext {
		c, _ := identity.NewCommandID()
		return webauthn.CeremonyContext{CommandID: c, TenantID: "tenant-a", AnonymousFlowID: "anonymize-preauth-flow", ActorID: "ingress-service", CorrelationID: "anonymize-discoverable"}
	}
	begin, err := discoverable.BeginDiscoverableAssertion(ctx, webauthn.BeginDiscoverableAssertionRequest{Context: anonymous(), Origin: "https://login.example.com"})
	if err != nil {
		t.Fatal("discoverable options", err)
	}
	ceremony, _ := begin.Ceremony()
	if _, err := discoverable.VerifyDiscoverableAssertion(ctx, webauthn.VerifyDiscoverableAssertionRequest{Context: anonymous(), CeremonyID: ceremony.ID, Origin: "https://login.example.com", ExpectedVersion: 1,
		Response: assertionResponse(t, private, id, handle, optionChallenge(t, ctx, begin.TransferJSON), 0x05, 1)}); err != nil {
		t.Fatal("discoverable assertion", err)
	}
	var signupEffects, discoveredEffects int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM webauthn.effects WHERE user_id IS NULL AND ceremony->'Intent'->'Context'->>'UserID'='prospective-user'),
 (SELECT count(*) FROM webauthn.effects WHERE user_id IS NULL AND after_credential->>'UserID'='prospective-user')`).Scan(&signupEffects, &discoveredEffects); err != nil || signupEffects == 0 || discoveredEffects == 0 {
		t.Fatal("real writers did not leave both anonymous effect kinds", signupEffects, discoveredEffects, err)
	}
	installUserAnonymizeConsumer(t, ctx, pool)
	workerConfig := userAnonymizeConfig(t)
	scope := userAnonymizeAdmission(t, ctx, pool, "prospective-user", finish.Context.CommandID, workerConfig)
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant-a' AND user_id='prospective-user'`)
	worker, err := webauthnpg.NewUserAnonymizeContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	result, err := worker.Contribute(ctx, scope, 1024)
	if err != nil || result.State != webauthnpg.UserAnonymizeApplied {
		t.Fatal("signup and discoverable erasure", result.State, err)
	}
	var live int
	// A discoverable options effect predates account selection and names no
	// user, so only effects whose retained JSON names the user count.
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM webauthn.effects WHERE strpos(ceremony::text||COALESCE(before_credential::text,'')||COALESCE(after_credential::text,''),'prospective-user')>0`).Scan(&live); err != nil || live != 0 {
		t.Fatal("anonymous effects kept the user's snapshots", live, err)
	}
}

func anonymizeExec(t *testing.T, ctx context.Context, pool *database.Pool, sql string) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
}

// webauthnRows digests every WebAuthn row of one user.
func webauthnRows(t *testing.T, ctx context.Context, pool *database.Pool, user string) string {
	t.Helper()
	var digest string
	if err := pool.Raw().QueryRow(ctx, `SELECT md5(
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.rp_id,c.credential_id)::text FROM webauthn.credentials c WHERE c.user_id=$1),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.ceremony_id)::text FROM webauthn.ceremonies r WHERE r.user_id=$1 OR r.signup_user_id=$1),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(e) ORDER BY e.command_id)::text FROM webauthn.effects e WHERE e.user_id=$1),''))`, user).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	return digest
}

func anonymizeService(t *testing.T, store webauthn.Store) webauthn.Service {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := webauthn.New(webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Example", Origins: []string{"https://login.example.com"}, Version: 1}, ChallengeKey: key, MaximumDuration: 10 * time.Second}, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func anonymizeContext(t *testing.T, user identity.UserID) webauthn.CeremonyContext {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: user, ActorID: "actor-a", CorrelationID: "anonymize-test"}
}

// registerAnonymizeTarget registers one key through the real service and
// returns the committed registration command.
func registerAnonymizeTarget(t *testing.T, ctx context.Context, store webauthn.Store, user identity.UserID, seed byte) identity.CommandID {
	t.Helper()
	svc := anonymizeService(t, store)
	begin := webauthn.BeginRegistrationRequest{Context: anonymizeContext(t, user), UserHandle: bytes.Repeat([]byte{seed + 6}, 32), Origin: "https://login.example.com"}
	options, err := svc.BeginRegistration(ctx, begin)
	if err != nil {
		t.Fatal(err)
	}
	record, _ := options.Ceremony()
	challenge := optionChallenge(t, ctx, options.TransferJSON)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	finish := webauthn.VerifyRegistrationRequest{Context: anonymizeContext(t, user), CeremonyID: record.ID, Origin: begin.Origin, Response: registrationResponse(t, key, bytes.Repeat([]byte{seed}, 32), challenge, 0x45, 0), ExpectedVersion: 1}
	if _, err := svc.VerifyRegistration(ctx, finish); err != nil {
		t.Fatal("register anonymization target", err)
	}
	return finish.Context.CommandID
}

func openAnonymizeCeremony(t *testing.T, ctx context.Context, store webauthn.Store, user identity.UserID, seed byte) {
	t.Helper()
	svc := anonymizeService(t, store)
	if _, err := svc.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: anonymizeContext(t, user), UserHandle: bytes.Repeat([]byte{seed + 6}, 32), Origin: "https://login.example.com"}); err != nil {
		t.Fatal(err)
	}
}

// installUserAnonymizeKernel adds the kernel status, privacy-export and
// anonymization-cascade history on top of the base fixture schema. With
// signup, it builds on the already installed passkey signup history instead.
func installUserAnonymizeKernel(t *testing.T, ctx context.Context, pool *database.Pool, signup ...bool) {
	t.Helper()
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil || len(base) == 0 {
		t.Fatal("kernel base history", err)
	}
	v := base[len(base)-1].Version()
	installed := v
	var below migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: v + 1}
	if len(signup) == 1 && signup[0] {
		below = kernel.PasskeyRegistrationMigrationSource{Base: kernel.PasswordSignupAcceptanceMigrationSource{Base: kernel.PasswordRegistrationMigrationSource{Base: kernel.CredentialMigrationSource{Base: below, Version: v + 2}, Version: v + 3}, Version: v + 4}, Version: v + 5}
		v += 4
		installed = v + 1
	}
	privacy := kernel.PrivacyExportMigrationSource{Base: below, Version: v + 2}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: v + 3, ValidationVersion: v + 4}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: v + 5}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() > installed {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("anonymization kernel migration", step.Name(), err)
			}
		}
	}
}

func installUserAnonymizeConsumer(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (webauthnpg.UserAnonymizeMigrationSource{CheckpointVersion: 600, CeremonySubjectVersion: 601, CeremonySignupVersion: 602, EffectSubjectVersion: 603, EffectDiscoveredVersion: 604, EffectSignupVersion: 605}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("webauthn anonymization migration", step.Name(), err)
		}
	}
}

func userAnonymizeConfig(t *testing.T) webauthnpg.UserAnonymizeConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return webauthnpg.UserAnonymizeConfig{MaximumDuration: 3 * time.Second,
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{41}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// userAnonymizeAdmission seeds the native pending cascade for user, held
// under a lawful hold, by copying the committed original command's journal.
func userAnonymizeAdmission(t *testing.T, ctx context.Context, pool *database.Pool, user string, original identity.CommandID, config webauthnpg.UserAnonymizeConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	id, _ := identity.NewCommandID()
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	prior, _ := base64.RawURLEncoding.DecodeString(string(original))
	cascade, _ := identity.NewCascadeID()
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id))
	event := sha256.Sum256(frame)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, prior}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, prior}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id='tenant-a' AND user_id=$1`, []any{user}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',$4,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$5,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1`, []any{user, string(cascade), command, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES('tenant-a',$1,1,0,'webauthn',1,$2)`, []any{string(cascade), config.ConsumerContract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed exact primary lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: cascade, Generation: 1}
}
