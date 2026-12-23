//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

func (s *securityKeyParentStore) LoadCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	return s.Store.LoadSecurityKeyCredential(ctx, q, id)
}

// Test-only original-primary admission oracle. It retains a fixed marker through
// the coordinator's real retained preparation path, never a factor proof.
type securityKeyFixtureAdmission struct{ owner *securityKeyOwner }

func (a securityKeyFixtureAdmission) Check(ctx context.Context) error { return ctx.Err() }
func (a securityKeyFixtureAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	return a.owner.GenerateFeaturePreparation(ctx, a.owner.command, generation)
}
func (p *securityKeyOwner) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command || p.completion == nil {
		return identity.ForbiddenError{}
	}
	_, _, _, err := w.FeatureScope(p)
	return err
}
func (p *securityKeyOwner) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}
func (p *securityKeyOwner) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.command || p.completion == nil || generation == 0 || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	return []byte("security-key-primary-admission-fixture"), nil
}
func (p *securityKeyOwner) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if c != p.command || p.completion == nil || generation == 0 || string(wire) != "security-key-primary-admission-fixture" || ctx.Err() != nil {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return c, p.plan, nil
}
func (p *securityKeyOwner) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if c != p.command || p.completion == nil || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	return securityKeyFixtureAdmission{p}, nil
}
func (p *securityKeyOwner) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	return securityKeyFixtureAdmission{p}, nil
}

func (s *securityKeyParentStore) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	participant, err := s.Store.SecurityKeyAssertionFinalization(input, s.scope)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	m, _ := input.Mutation()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	p := &securityKeyOwner{
		finalization: participant,
		op:           securityKeyTestOperation("security-key-assert-verify", true),
		life:         kernel.LifecyclePlan{EventType: "session.created.v1"},
		child:        s.child,
		completion: &kernel.MFACompletionPlan{ID: s.scope.ContinuationID, UserID: m.Context.UserID,
			ScopeDigest: [32]byte{3}, PolicyVersion: 1, FactorVersion: 1, ContinuationVersion: 1},
		denyCheck: s.denyCheck,
	}
	s.lastAssertion = p
	result, runErr := s.execute(ctx, p, m.Context, fields)
	s.lastError = runErr
	c, err := participant.Result(result)
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	return c, result.Outcome, err
}

// securityKeyAssertionFixture is one genuine registered security key, an open
// identified assertion path and one seeded MFA child on a fresh database.
// Original primary/child admission is a labeled seeded fixture, not a new
// verifier. Real WebAuthn signatures, the public one-use participant and the
// actual native coordinator Apply/final Check/commit/rollback are exercised.
type securityKeyAssertionFixture struct {
	ctx     context.Context
	pool    *database.Pool
	parent  *securityKeyParentStore
	service webauthn.Service
	handle  []byte
	id      []byte
	signer  *ecdsa.PrivateKey
	child   kernel.CapabilityPlan
}

// securityKeyAssertionState is the committed protocol and child state that a
// completion attempt may change.
type securityKeyAssertionState struct {
	version, uses, effects, consumed, consumedBy int
	state                                        string
}

func newSecurityKeyAssertionFixture(t *testing.T) *securityKeyAssertionFixture {
	t.Helper()
	ctx, pool, config, native := nativeFixture(t)
	preparation, err := (kernel.CounterPreparationMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{
		Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 100}, Version: 101}, Version: 102}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range preparation[len(preparation)-3:] {
		if _, err = pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("original preparation fixture history", err)
		}
	}
	history, err := (webauthnpg.SecurityKeyMigrationSource{Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	migration, err := fs.ReadFile(capabilitypg.Migrations(), "001_identity_one_use.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, strings.Split(string(migration), "-- +migrations Down")[0]); err != nil {
		t.Fatal(err)
	}
	childID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flowID, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	f := &securityKeyAssertionFixture{ctx: ctx, pool: pool, handle: bytes.Repeat([]byte{4}, 32), id: []byte("selected-second-factor")}
	f.parent = &securityKeyParentStore{Store: native, pool: pool, config: config,
		scope: webauthnpg.SecurityKeyContinuationScope{ContinuationID: childID, PreAuthID: flowID}}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = webauthn.New(webauthn.Config{TenantID: "tenant-a",
		RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1},
		ChallengeKey: key, MaximumDuration: 5 * time.Second}, webauthn.Dependencies{Store: f.parent})
	if err != nil {
		t.Fatal(err)
	}
	options, err := f.service.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: f.fresh(t, "user-a"), UserHandle: f.handle, Origin: "https://login.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, _ := options.Ceremony()
	challenge := optionChallenge(t, ctx, options.TransferJSON)
	f.signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.service.VerifyRegistration(ctx, webauthn.VerifyRegistrationRequest{Context: f.fresh(t, "user-a"), CeremonyID: ceremony.ID,
		Origin: "https://login.example.com", Response: registrationResponse(t, f.signer, f.id, challenge, 0x45, 1), ExpectedVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	f.child = f.issueChild(t, childID, 4)
	return f
}

// issueChild seeds one MFA completion child and selects it, with its own
// continuation scope, for the next assertion finalization.
func (f *securityKeyAssertionFixture) issueChild(t *testing.T, id identity.CommandID, digest byte) kernel.CapabilityPlan {
	t.Helper()
	var now time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	child := kernel.CapabilityPlan{CapabilityID: string(id), Purpose: "identity.mfa.complete", ReplayKeyVersion: 1,
		ReplayDigest: [32]byte{digest}, ProofFingerprint: [32]byte{5}, ExpiresAt: now.UTC().Truncate(time.Second).Add(time.Minute), MaxUses: 1}
	_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses) VALUES('tenant-a',$1,$2,$3,$4,$5,$6,$7)`,
		string(child.Purpose), child.ReplayKeyVersion, child.ReplayDigest[:], child.CapabilityID, child.ProofFingerprint[:], child.ExpiresAt, child.MaxUses)
	if err != nil {
		t.Fatal(err)
	}
	f.parent.scope.ContinuationID = id
	f.parent.child = &child
	return child
}

func (f *securityKeyAssertionFixture) fresh(t *testing.T, actor identity.ActorID) webauthn.CeremonyContext {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: actor, CorrelationID: "security-key-final-check"}
}

// begin opens one identified assertion ceremony restricted to the enrolled key.
func (f *securityKeyAssertionFixture) begin(t *testing.T) (string, string) {
	t.Helper()
	assertion, err := f.service.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: f.fresh(t, "transport"), UserHandle: f.handle,
		Origin: "https://login.example.com", AllowedCredentials: [][]byte{f.id}})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, _ := assertion.Ceremony()
	return ceremony.ID, optionChallenge(t, f.ctx, assertion.TransferJSON)
}

func (f *securityKeyAssertionFixture) request(t *testing.T, ceremonyID string, response []byte, credentialVersion uint64) webauthn.VerifyAssertionRequest {
	t.Helper()
	return webauthn.VerifyAssertionRequest{Context: f.fresh(t, "transport"), CeremonyID: ceremonyID,
		Origin: "https://login.example.com", Response: response, ExpectedVersion: 1, ExpectedCredentialVersion: credentialVersion}
}

func (f *securityKeyAssertionFixture) read(t *testing.T, ceremonyID string, command identity.CommandID) securityKeyAssertionState {
	t.Helper()
	var s securityKeyAssertionState
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.version::integer,k.uses,k.state,(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.mfa.security-key-assert-verify'),(SELECT count(*) FROM webauthn.ceremonies WHERE ceremony_id=$2 AND consumed_by IS NOT NULL),(SELECT count(*) FROM webauthn.ceremonies WHERE ceremony_id=$2 AND consumed_by=$3) FROM webauthn.credentials c CROSS JOIN public.capability_identity_one_use k WHERE c.credential_id=$1 AND k.capability_id=$4`,
		f.id, ceremonyID, string(command), f.child.CapabilityID).Scan(&s.version, &s.uses, &s.state, &s.effects, &s.consumed, &s.consumedBy)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// This is protocol-parent custody proof, not an authenticated-session/MFA
// service claim.
func TestSecurityKeyAssertionFinalCheckPostgres(t *testing.T) {
	for _, deny := range []bool{false, true} {
		name := "commit"
		if deny {
			name = "final-check-denial"
		}
		t.Run(name, func(t *testing.T) {
			f := newSecurityKeyAssertionFixture(t)
			parent := f.parent
			parent.denyCheck = deny
			ceremonyID, challenge := f.begin(t)
			request := f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
			verified, verifyErr := f.service.VerifyAssertion(f.ctx, request)
			phase := parent.lastAssertion
			if phase == nil {
				t.Fatalf("genuine assertion did not reach root finalization: %v", verifyErr)
			}
			if !phase.applied || !phase.accessorDenied || !phase.checked {
				var invalid identity.InvalidInputError
				_ = errors.As(parent.lastError, &invalid)
				t.Fatalf("genuine assertion did not survive original-owner final Check: %v; native %T %v field=%s; entered=%t apply-error=%T applied=%t final-accessor-denied=%t checked=%t", verifyErr, parent.lastError, parent.lastError, invalid.Field, phase.entered, phase.applyError, phase.applied, phase.accessorDenied, phase.checked)
			}
			s := f.read(t, ceremonyID, request.Context.CommandID)
			if deny {
				if _, ok := verified.Credential(); verifyErr == nil || ok || s.version != 1 || s.uses != 0 || s.state != "released" || s.effects != 0 || s.consumedBy != 0 {
					t.Fatal("forced final denial retained provisional protocol/child effects", verifyErr, s)
				}
			} else {
				if _, ok := verified.Credential(); verifyErr != nil || !ok || s.version != 2 || s.uses != 1 || s.state != "finalized" || s.effects != 1 || s.consumedBy != 1 {
					t.Fatal("genuine assertion did not commit protocol and child together", verifyErr, s)
				}
			}
			parent.lastAssertion = nil
			retry, retryErr := f.service.VerifyAssertion(f.ctx, request)
			if _, ok := retry.Credential(); retryErr == nil || ok || parent.lastAssertion != nil && parent.lastAssertion.applied {
				t.Fatal("exact retry re-executed assertion or returned fresh verified result", retryErr)
			}
			s = f.read(t, ceremonyID, request.Context.CommandID)
			if !deny && (s.version != 2 || s.uses != 1 || s.effects != 1 || s.consumedBy != 1) {
				t.Fatal("retry repeated committed protocol/child effects")
			}
			if deny && (s.version != 1 || s.uses != 0 || s.effects != 0 || s.consumedBy != 0) {
				t.Fatal("retry revived denied completion")
			}
		})
	}
}

// Service-level protocol denials around the security-key second-factor
// assertion: a wrong signature, a non-advancing counter, a response bound to
// another ceremony, a stale credential version and a stale response on a new
// ceremony are each denied by the WebAuthn service before the MFA parent's
// finalization runs, without a credential version change, child use, protocol
// effect or ceremony consumption. A denied attempt must not burn the open
// ceremony for the genuine key holder. Ceremony one-use is proven separately by
// TestSecurityKeyAssertionCeremonyReplayPostgres.
func TestSecurityKeyAssertionDenialPostgres(t *testing.T) {
	f := newSecurityKeyAssertionFixture(t)
	unchanged := securityKeyAssertionState{version: 1, state: "issued"}
	deny := func(t *testing.T, name string, request webauthn.VerifyAssertionRequest, want securityKeyAssertionState) {
		t.Helper()
		f.parent.lastAssertion = nil
		verified, err := f.service.VerifyAssertion(f.ctx, request)
		var denied webauthn.Denied
		if _, ok := verified.Credential(); !errors.As(err, &denied) || ok {
			t.Fatalf("%s was not denied: %T %v", name, err, err)
		}
		if f.parent.lastAssertion != nil {
			t.Fatalf("%s reached MFA parent finalization", name)
		}
		if got := f.read(t, request.CeremonyID, request.Context.CommandID); got.version != want.version || got.uses != want.uses || got.state != want.state || got.effects != want.effects || got.consumed != want.consumed || got.consumedBy != 0 {
			t.Fatalf("%s changed committed state: got %+v want %+v", name, got, want)
		}
	}

	ceremonyID, challenge := f.begin(t)
	attacker, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deny(t, "wrong signature", f.request(t, ceremonyID, assertionResponse(t, attacker, f.id, f.handle, challenge, 0x05, 2), 1), unchanged)
	deny(t, "stale counter", f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 1), 1), unchanged)
	other, _ := f.begin(t)
	deny(t, "response for another ceremony", f.request(t, other, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1), unchanged)

	genuine := assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2)
	request := f.request(t, ceremonyID, genuine, 1)
	if verified, err := f.service.VerifyAssertion(f.ctx, request); err != nil {
		t.Fatal("genuine assertion after denied attempts", err)
	} else if _, ok := verified.Credential(); !ok {
		t.Fatal("genuine assertion after denied attempts returned no credential")
	}
	if got := f.read(t, ceremonyID, request.Context.CommandID); got.version != 2 || got.uses != 1 || got.state != "finalized" || got.effects != 1 || got.consumedBy != 1 {
		t.Fatalf("genuine completion did not commit once: %+v", got)
	}

	next, nextChallenge := f.begin(t)
	open := securityKeyAssertionState{version: 2, uses: 1, state: "finalized", effects: 1}
	deny(t, "stale credential version", f.request(t, next, assertionResponse(t, f.signer, f.id, f.handle, nextChallenge, 0x05, 3), 1), open)
	deny(t, "stale response on new ceremony", f.request(t, next, genuine, 2), open)
	deny(t, "stale counter on new ceremony", f.request(t, next, assertionResponse(t, f.signer, f.id, f.handle, nextChallenge, 0x05, 2), 2), open)
}

// Ceremony one-use is the decisive replay guard: for a backup-eligible key a
// non-advancing counter is only a risk signal, so an otherwise valid freshly
// signed (advancing) response against the already consumed ceremony, under a
// fresh command, MFA scope and child, must reach the parent finalization and
// be refused by the protocol phase's one-use ceremony consumption, rolling back
// the new child and leaving the committed credential unchanged.
func TestSecurityKeyAssertionCeremonyReplayPostgres(t *testing.T) {
	f := newSecurityKeyAssertionFixture(t)
	ceremonyID, challenge := f.begin(t)
	request := f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	if verified, err := f.service.VerifyAssertion(f.ctx, request); err != nil {
		t.Fatal("genuine assertion", err)
	} else if _, ok := verified.Credential(); !ok {
		t.Fatal("genuine assertion returned no credential")
	}
	childID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	replayChild := f.issueChild(t, childID, 6)
	f.parent.lastAssertion = nil
	replay := f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 3), 2)
	verified, err := f.service.VerifyAssertion(f.ctx, replay)
	if _, ok := verified.Credential(); err == nil || ok {
		t.Fatal("consumed ceremony replay was verified", err)
	}
	phase := f.parent.lastAssertion
	if phase == nil || !phase.entered || phase.applied {
		t.Fatalf("replay was not refused inside protected Apply: %+v", phase)
	}
	var forbidden identity.ForbiddenError
	if !errors.As(phase.applyError, &forbidden) {
		t.Fatalf("replay Apply failed for another reason: %T %v", phase.applyError, phase.applyError)
	}
	if got := f.read(t, ceremonyID, replay.Context.CommandID); got.version != 2 || got.uses != 1 || got.state != "finalized" || got.effects != 1 || got.consumed != 1 || got.consumedBy != 0 {
		t.Fatalf("replay changed committed protocol state: %+v", got)
	}
	var uses int
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT uses,state FROM public.capability_identity_one_use WHERE capability_id=$1`, replayChild.CapabilityID).Scan(&uses, &state); err != nil {
		t.Fatal(err)
	}
	if uses != 0 || state != "released" {
		t.Fatal("replay consumed or retained the fresh MFA child", uses, state)
	}
}

// Security-key MFA never records a clone verdict: even with CloneVerdict
// selected, a genuinely signed regressed counter on this identified path is
// the same plain denial and commits nothing.
func TestSecurityKeyAssertionCloneEvidenceCommitsNothingPostgres(t *testing.T) {
	f := newSecurityKeyAssertionFixture(t)
	ceremonyID, challenge := f.begin(t)
	if _, err := f.service.VerifyAssertion(f.ctx, f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)); err != nil {
		t.Fatal("genuine assertion", err)
	}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := webauthn.New(webauthn.Config{TenantID: "tenant-a",
		RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1},
		ChallengeKey: key, MaximumDuration: 5 * time.Second, CloneVerdict: true}, webauthn.Dependencies{Store: f.parent})
	if err != nil {
		t.Fatal(err)
	}
	f.issueChild(t, f.fresh(t, "child").CommandID, 6)
	assertion, err := selected.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: f.fresh(t, "transport"), UserHandle: f.handle, Origin: "https://login.example.com", AllowedCredentials: [][]byte{f.id}})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, _ := assertion.Ceremony()
	regressed := f.request(t, ceremony.ID, assertionResponse(t, f.signer, f.id, f.handle, optionChallenge(t, f.ctx, assertion.TransferJSON), 0x05, 2), 2)
	before := f.read(t, ceremony.ID, regressed.Context.CommandID)
	f.parent.lastAssertion = nil
	var denied webauthn.Denied
	if _, err := selected.VerifyAssertion(f.ctx, regressed); !errors.As(err, &denied) || errors.As(err, new(webauthn.CloneDetected)) {
		t.Fatal("security-key clone evidence was not a plain denial", err)
	}
	if f.parent.lastAssertion != nil {
		t.Fatal("security-key clone evidence reached MFA finalization")
	}
	after := f.read(t, ceremony.ID, regressed.Context.CommandID)
	current, err := f.parent.Store.LoadCredential(f.ctx, webauthn.Lookup{Context: f.fresh(t, "user-a"), RPID: "example.com"}, f.id)
	if err != nil || after != before || current.Compromised || len(current.PublicKey) == 0 {
		t.Fatal("security-key clone evidence committed state", err)
	}
}
