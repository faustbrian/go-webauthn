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
}

func (s *stepUpParentStore) LoadCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	return s.Store.LoadSecurityKeyStepUpCredential(ctx, q, id)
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
	owner := &securityKeyOwner{creation: participant, op: securityKeyTestOperation("security-key-step-up-options", false), life: kernel.LifecyclePlan{EventType: "mfa.security-key.step-up-challenge-created.v1", BeforeVersion: 1, AfterVersion: 2}}
	result, runErr := s.execute(ctx, owner, i.Context, fields)
	s.lastError = runErr
	r, ch, err := participant.Result(result)
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	return r, ch, result.Outcome, err
}

func (s *stepUpParentStore) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	participant, err := s.Store.SecurityKeyStepUpAssertionFinalization(input, s.finalScope)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	m, _ := input.Mutation()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	// The options command bound the options scope; a finalization under any
	// other scope must be refused against that original binding.
	if s.finalScope != s.optionsScope {
		options, oerr := webauthnpg.SecurityKeyStepUpFieldsForTest(s.optionsScope)
		if oerr != nil {
			return webauthn.Credential{}, identity.CommitOutcomeInvalid, oerr
		}
		fields = append(fields[:1], options)
	}
	owner := &securityKeyOwner{finalization: participant, op: securityKeyTestOperation("security-key-step-up-verify", false), life: kernel.LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: 1, AfterVersion: 2}}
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
	return f
}

func (f *stepUpFixture) self(t *testing.T) webauthn.CeremonyContext {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "security-key-step-up"}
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
	request := webauthn.VerifyAssertionRequest{Context: f.self(t), CeremonyID: ceremonyID, Origin: "https://login.example.com", Response: response, ExpectedVersion: 1, ExpectedCredentialVersion: credentialVersion}
	verified, err := f.service.VerifyAssertion(f.ctx, request)
	return verified, request, err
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
// one the command bound, an assertion without user verification and a
// non-advancing counter on a non-backup key.
func TestSecurityKeyStepUpRefusesAnotherScopeAndUnverifiedUsersPostgres(t *testing.T) {
	f := newStepUpFixture(t)
	ceremonyID, challenge := f.begin(t)
	other := f.parent.optionsScope
	other.RecordID = "organization-b"
	f.parent.finalScope = other
	if verified, _, err := f.verify(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 1); err == nil {
		if _, ok := verified.Credential(); ok {
			t.Fatal("a finalization under another organization was admitted")
		}
	}
	if version, effects, consumed := f.read(ceremonyID); version != 1 || effects != 0 || consumed != 0 {
		t.Fatal("a refused scope left committed effects", version, effects, consumed)
	}
	f.parent.finalScope = f.parent.optionsScope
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
