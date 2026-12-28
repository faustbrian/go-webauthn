//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// stepUpParentStore is a step-up protocol parent: it creates ceremonies and
// finalizes assertions through the step-up stage under the scopes it holds,
// reusing the security-key parent's coordinator fixture.
type stepUpParentStore struct {
	*securityKeyParentStore
	optionsScope, finalScope webauthnpg.SecurityKeyStepUpScope
	lastStepUp               *securityKeyOwner
	// skipScopeCheck reads the credential without the step-up pre-check, so
	// a row can reach the consume's digest backstop as a race would.
	skipScopeCheck bool
	// finalizations counts FinalizeAssertion calls; finalizeError keeps the
	// stage selection's own refusal, so a row can name the check it reached.
	finalizations int
	finalizeError error
	// owner and relabel stand in for a parent whose credential read looks
	// the key up as another user (owner) and returns it as the caller's own,
	// so the row reaches finalization.
	owner   identity.UserID
	relabel func(webauthn.Credential) webauthn.Credential
	// lifeShift declares a verify lifecycle off the credential's real
	// versions, so a row can show the stage binds them.
	lifeShift uint64
}

func (s *stepUpParentStore) LoadCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	if s.skipScopeCheck {
		return s.Store.LoadCredential(ctx, q, id)
	}
	if s.owner != "" {
		q.Context.UserID, q.Context.ActorID = s.owner, identity.ActorID(s.owner)
	}
	c, err := s.Store.LoadSecurityKeyStepUpCredential(ctx, q, id, s.finalScope)
	if err == nil && s.relabel != nil {
		c = s.relabel(c)
	}
	return c, err
}

func (s *stepUpParentStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	i, err := input.Intent()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	participant, err := s.Store.SecurityKeyStepUpAssertionCreation(input, s.optionsScope)
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	defer participant.Discard()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	op := securityKeyTestOperation("security-key-step-up-options", false)
	op.RecordRequirement = identity.FeatureRecordOmitted
	owner := &securityKeyOwner{creation: participant, op: op, life: kernel.LifecyclePlan{EventType: "mfa.security-key.step-up-challenge-created.v1"}}
	result, runErr := s.execute(ctx, owner, i.Context, fields)
	s.lastError = runErr
	r, ch, err := participant.Result(result)
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	return r, ch, result.Outcome, err
}

func (s *stepUpParentStore) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	s.finalizations++
	participant, err := s.Store.SecurityKeyStepUpAssertionFinalization(input, s.finalScope)
	s.finalizeError = err
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	m, _ := input.Mutation()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	life := kernel.LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: m.Before.Version + s.lifeShift, AfterVersion: m.After.Version + s.lifeShift}
	owner := &securityKeyOwner{finalization: participant, op: securityKeyTestOperation("security-key-step-up-verify", false), life: life}
	s.lastStepUp = owner
	result, runErr := s.execute(ctx, owner, m.Context, fields)
	s.lastError = runErr
	c, err := participant.Result(result)
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	return c, result.Outcome, err
}

// stepUpFixture is one genuine registered security key and a step-up
// service whose parent finalizes through the step-up stage.
type stepUpFixture struct {
	ctx     context.Context
	parent  *stepUpParentStore
	service webauthn.Service
	read    func(ceremonyID string) (version, effects, consumed int)
	exec    func(sql string, args ...any)
	handle  []byte
	id      []byte
	signer  *ecdsa.PrivateKey
}

func newStepUpFixture(t *testing.T) *stepUpFixture {
	t.Helper()
	register := newSecurityKeyAssertionFixture(t)
	scope := webauthnpg.SecurityKeyStepUpScope{SessionID: "session-a", SessionVersion: 1, Purpose: "identity.organization.archive", RecordID: "organization-a"}
	parent := &stepUpParentStore{securityKeyParentStore: register.parent, optionsScope: scope, finalScope: scope}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	service, err := webauthn.New(webauthn.Config{TenantID: "tenant-a",
		RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1},
		ChallengeKey: key, MaximumDuration: 5 * time.Second}, webauthn.Dependencies{Store: parent})
	if err != nil {
		t.Fatal(err)
	}
	f := &stepUpFixture{ctx: register.ctx, parent: parent, service: service, handle: register.handle, id: register.id, signer: register.signer}
	f.read = func(ceremonyID string) (version, effects, consumed int) {
		t.Helper()
		if err := register.pool.Raw().QueryRow(register.ctx, `SELECT (SELECT version::integer FROM webauthn.credentials WHERE credential_id=$1),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.mfa.security-key-step-up-verify'),(SELECT count(*) FROM webauthn.ceremonies WHERE ceremony_id=$2 AND consumed_by IS NOT NULL)`, register.id, ceremonyID).Scan(&version, &effects, &consumed); err != nil {
			t.Fatal(err)
		}
		return
	}
	f.exec = func(sql string, args ...any) {
		t.Helper()
		if _, err := register.pool.Raw().Exec(register.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *stepUpFixture) self(t *testing.T) webauthn.CeremonyContext {
	t.Helper()
	return f.as(t, "user-a")
}

func (f *stepUpFixture) as(t *testing.T, user identity.UserID) webauthn.CeremonyContext {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: user, ActorID: identity.ActorID(user), CorrelationID: "security-key-step-up"}
}

func (f *stepUpFixture) begin(t *testing.T) (string, string) {
	t.Helper()
	options, err := f.service.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: f.self(t), UserHandle: f.handle, Origin: "https://login.example.com", AllowedCredentials: [][]byte{f.id}})
	if err != nil {
		t.Fatal("step-up options were refused", err)
	}
	ceremony, _ := options.Ceremony()
	return ceremony.ID, optionChallenge(t, f.ctx, options.TransferJSON)
}

func (f *stepUpFixture) verify(t *testing.T, ceremonyID string, response []byte, credentialVersion uint64) (webauthn.VerifiedAssertion, webauthn.VerifyAssertionRequest, error) {
	t.Helper()
	return f.verifyAs(t, f.self(t), ceremonyID, response, credentialVersion)
}

func (f *stepUpFixture) verifyAs(t *testing.T, c webauthn.CeremonyContext, ceremonyID string, response []byte, credentialVersion uint64) (webauthn.VerifiedAssertion, webauthn.VerifyAssertionRequest, error) {
	t.Helper()
	request := webauthn.VerifyAssertionRequest{Context: c, CeremonyID: ceremonyID, Origin: "https://login.example.com", Response: response, ExpectedVersion: 1, ExpectedCredentialVersion: credentialVersion}
	verified, err := f.service.VerifyAssertion(f.ctx, request)
	return verified, request, err
}

// refusedBeforeReservation requires a definite step-up refusal that ran no
// protected Work at all.
func (f *stepUpFixture) refusedBeforeReservation(t *testing.T, name string, verified webauthn.VerifiedAssertion, err error) {
	t.Helper()
	var denied webauthn.Denied
	if _, ok := verified.Credential(); ok || !errors.As(err, &denied) {
		t.Fatal("a step-up was not refused definitely", name, err)
	}
	if f.parent.lastStepUp != nil {
		t.Fatal("a definite step-up refusal reached protected Work", name)
	}
}

// refusedAtConsume requires a refused step-up whose protected Apply ran
// and was refused by the ceremony consume itself, not by an earlier check.
func (f *stepUpFixture) refusedAtConsume(t *testing.T, name string, verified webauthn.VerifiedAssertion, err error) {
	t.Helper()
	if _, ok := verified.Credential(); ok || err == nil {
		t.Fatal("a step-up was admitted", name, err)
	}
	owner := f.parent.lastStepUp
	var forbidden identity.ForbiddenError
	if owner == nil || owner.applied || !errors.As(owner.applyError, &forbidden) {
		t.Fatalf("%s was not refused at the ceremony consume: %+v", name, owner)
	}
}

// TestSecurityKeyStepUpCommitsOnceUnderItsScopePostgres verifies a genuine
// user-verified assertion through the step-up stage: the counter transition,
// one step-up effect and the ceremony consumption commit together, and an
// exact retry re-executes nothing.
func TestSecurityKeyStepUpCommitsOnceUnderItsScopePostgres(t *testing.T) {
	f := newStepUpFixture(t)
	ceremonyID, challenge := f.begin(t)
	verified, request, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	if _, ok := verified.Credential(); err != nil || !ok {
		t.Fatalf("a genuine step-up assertion was refused: %v; parent %v", err, f.parent.lastError)
	}
	if version, effects, consumed := f.read(ceremonyID); version != 2 || effects != 1 || consumed != 1 {
		t.Fatal("the step-up did not commit its counter, effect and ceremony together", version, effects, consumed)
	}
	f.parent.lastStepUp = nil
	retry, err := f.service.VerifyAssertion(f.ctx, request)
	if _, ok := retry.Credential(); err == nil || ok || f.parent.lastStepUp != nil && f.parent.lastStepUp.applied {
		t.Fatal("an exact retry re-executed the step-up", err)
	}
	if version, effects, consumed := f.read(ceremonyID); version != 2 || effects != 1 || consumed != 1 {
		t.Fatal("a retry repeated committed step-up effects")
	}
}

// TestSecurityKeyStepUpRefusesAnotherScopeAndUnverifiedUsersPostgres refuses,
// without any committed effect, a finalization under a scope other than the
// one its ceremony stored at options, an assertion without user verification
// and a non-advancing counter on a non-backup key. The parent builds every
// verify command from the participant's own fields, as production does.
func TestSecurityKeyStepUpRefusesAnotherScopeAndUnverifiedUsersPostgres(t *testing.T) {
	f := newStepUpFixture(t)
	ceremonyID, challenge := f.begin(t)
	original := f.parent.optionsScope
	others := map[string]func(*webauthnpg.SecurityKeyStepUpScope){
		"another organization":    func(s *webauthnpg.SecurityKeyStepUpScope) { s.RecordID = "organization-b" },
		"another purpose":         func(s *webauthnpg.SecurityKeyStepUpScope) { s.Purpose = "identity.organization.delete" },
		"another session":         func(s *webauthnpg.SecurityKeyStepUpScope) { s.SessionID = "session-b" },
		"another session version": func(s *webauthnpg.SecurityKeyStepUpScope) { s.SessionVersion = 2 },
	}
	for name, change := range others {
		other := original
		change(&other)
		f.parent.finalScope = other
		f.parent.lastStepUp = nil
		verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
		f.refusedBeforeReservation(t, name, verified, err)
		if version, effects, consumed := f.read(ceremonyID); version != 1 || effects != 0 || consumed != 0 {
			t.Fatal("a refused scope left committed effects", name, version, effects, consumed)
		}
	}
	f.parent.finalScope = original
	for name, flags := range map[string]byte{"no user verification": 0x01} {
		verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, flags, 2), 1)
		var denied webauthn.Denied
		if _, ok := verified.Credential(); ok || !errors.As(err, &denied) {
			t.Fatal("an assertion was admitted", name, err)
		}
	}
	verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 1), 1)
	var denied webauthn.Denied
	if _, ok := verified.Credential(); ok || !errors.As(err, &denied) {
		t.Fatal("a non-advancing counter was admitted", err)
	}
	if version, effects, consumed := f.read(ceremonyID); version != 1 || effects != 0 || consumed != 0 {
		t.Fatal("refused assertions left committed effects", version, effects, consumed)
	}
	if verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1); err != nil {
		t.Fatal("the genuine holder lost the open ceremony after refusals", err)
	} else if _, ok := verified.Credential(); !ok {
		t.Fatal("the genuine step-up returned no credential")
	}
}

// TestSecurityKeyStepUpBindsTheCredentialVersionsPostgres refuses, with
// nothing consumed, a verify whose declared lifecycle is not the credential's
// real version move, then commits the same assertion under the real one.
func TestSecurityKeyStepUpBindsTheCredentialVersionsPostgres(t *testing.T) {
	f := newStepUpFixture(t)
	ceremonyID, challenge := f.begin(t)
	f.parent.lifeShift = 1
	verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	if _, ok := verified.Credential(); ok || err == nil {
		t.Fatal("a verify declaring another credential version was admitted", err)
	}
	if version, effects, consumed := f.read(ceremonyID); version != 1 || effects != 0 || consumed != 0 {
		t.Fatal("a refused lifecycle left committed effects", version, effects, consumed)
	}
	f.parent.lifeShift = 0
	verified, _, err = f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	if _, ok := verified.Credential(); err != nil || !ok {
		t.Fatal("the real credential version move was refused", err)
	}
	if version, effects, consumed := f.read(ceremonyID); version != 2 || effects != 1 || consumed != 1 {
		t.Fatal("the step-up did not move the credential once", version, effects, consumed)
	}
}

// TestSecurityKeyStepUpRefusesAMissingScopeDigestPostgres refuses, with
// nothing consumed, a step-up ceremony whose stored scope digest is absent,
// definitely at the pre-check and fail-closed at the consume backstop.
func TestSecurityKeyStepUpRefusesAMissingScopeDigestPostgres(t *testing.T) {
	f := newStepUpFixture(t)
	ceremonyID, challenge := f.begin(t)
	f.exec(`UPDATE webauthn.ceremonies SET step_up_scope_digest=NULL WHERE ceremony_id=$1`, ceremonyID)
	verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	f.refusedBeforeReservation(t, "missing scope digest", verified, err)
	if version, effects, consumed := f.read(ceremonyID); version != 1 || effects != 0 || consumed != 0 {
		t.Fatal("a missing scope digest left committed effects", version, effects, consumed)
	}
	// The consume's digest match is the race backstop: a finalization that
	// passed no pre-check, under a NULL or another digest, still consumes
	// nothing.
	f.parent.skipScopeCheck = true
	verified, _, err = f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	f.refusedAtConsume(t, "missing scope digest backstop", verified, err)
	other := f.parent.optionsScope
	other.Purpose = "identity.organization.delete"
	f.parent.finalScope = other
	f.parent.lastStepUp = nil
	second, secondChallenge := f.begin(t)
	verified, _, err = f.verify(t, second, assertionResponse(t, f.signer, f.id, f.handle, secondChallenge, 0x05, 2), 1)
	f.refusedAtConsume(t, "another scope backstop", verified, err)
	for _, id := range []string{ceremonyID, second} {
		if version, effects, consumed := f.read(id); version != 1 || effects != 0 || consumed != 0 {
			t.Fatal("a backstop refusal left committed effects", version, effects, consumed)
		}
	}
}

// TestSecurityKeyStepUpRefusesAnotherUserAtTheRootPostgres covers the first
// layer: user-b finalizing user-a's legitimate step-up ceremony with
// user-a's key. The genuine root service refuses it definitely, because the
// ceremony and the credential name another user, before any finalization,
// and nothing is consumed.
func TestSecurityKeyStepUpRefusesAnotherUserAtTheRootPostgres(t *testing.T) {
	f := newStepUpFixture(t)
	f.exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-b','active',1)`)
	ceremonyID, challenge := f.begin(t)
	f.parent.lastStepUp = nil
	verified, _, err := f.verifyAs(t, f.as(t, "user-b"), ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1)
	f.refusedBeforeReservation(t, "another user at the root", verified, err)
	if f.parent.finalizations != 0 {
		t.Fatal("the root let another user's assertion reach finalization", f.parent.finalizations)
	}
	if version, effects, consumed := f.read(ceremonyID); version != 1 || effects != 0 || consumed != 0 {
		t.Fatal("another user at the root left committed effects", version, effects, consumed)
	}
}

// TestSecurityKeyStepUpRefusesAnotherUsersKeyFromABuggyParentPostgres covers
// the second layer: the owner-bound credential update. User-b's legitimate
// step-up ceremony is finalized with an assertion from user-a's key, and the
// parent's credential read looks the key up as user-a and returns it
// labelled as user-b's, which gets past the root's user and handle checks. The row reaches the stage's
// finalization and its Apply, where the credential update is bound to the
// stored owner, record and user handle link. It is refused with nothing
// consumed and the key unchanged.
func TestSecurityKeyStepUpRefusesAnotherUsersKeyFromABuggyParentPostgres(t *testing.T) {
	f := newStepUpFixture(t)
	handleB := bytes.Repeat([]byte{5}, 32)
	f.exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-b','active',1)`)
	options, err := f.service.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: f.as(t, "user-b"), UserHandle: handleB, Origin: "https://login.example.com", AllowedCredentials: [][]byte{f.id}})
	if err != nil {
		t.Fatal("user-b's own step-up options were refused", err)
	}
	ceremony, _ := options.Ceremony()
	challenge := optionChallenge(t, f.ctx, options.TransferJSON)
	f.parent.owner = "user-a"
	f.parent.relabel = func(c webauthn.Credential) webauthn.Credential {
		c.UserID, c.UserHandle = "user-b", bytes.Clone(handleB)
		return c
	}
	f.parent.lastStepUp = nil
	verified, _, err := f.verifyAs(t, f.as(t, "user-b"), ceremony.ID, assertionResponse(t, f.signer, f.id, handleB, challenge, 0x05, 2), 1)
	if f.parent.finalizations != 1 || f.parent.finalizeError != nil {
		t.Fatal("the row did not reach step-up finalization", f.parent.finalizations, f.parent.finalizeError, err)
	}
	if _, ok := verified.Credential(); ok || err == nil {
		t.Fatal("another user's key completed a step-up", err)
	}
	owner := f.parent.lastStepUp
	var conflict identity.ConflictError
	if owner == nil || owner.applied || !errors.As(owner.applyError, &conflict) {
		t.Fatalf("another user's key was not refused by the owner-bound credential update: %+v", owner)
	}
	if version, effects, consumed := f.read(ceremony.ID); version != 1 || effects != 0 || consumed != 0 {
		t.Fatal("another user's key left committed effects", version, effects, consumed)
	}
}
