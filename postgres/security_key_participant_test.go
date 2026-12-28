package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

type securityKeyCaptureStore struct {
	webauthn.Store
	creation webauthn.CeremonyCreation
}

func (s *securityKeyCaptureStore) CreateCeremony(_ context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	s.creation = input
	return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeNotCommitted, webauthn.Denied{}
}

func TestSecurityKeyOpaqueCreationKeepsPasskeyProfilesSeparate(t *testing.T) {
	ctx := context.Background()
	capture := &securityKeyCaptureStore{}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := webauthn.New(webauthn.Config{TenantID: "tenant", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Example", Origins: []string{"https://example.com"}, Version: 1}, MaximumDuration: time.Second, ChallengeKey: key}, webauthn.Dependencies{Store: capture})
	if err != nil {
		t.Fatal(err)
	}
	// This offline test stops at the constructor/intent boundary. No method on
	// this deliberately unconnected native pool may be invoked.
	native := &Store{pool: &database.Pool{}, config: func() Config { return Config{} }}
	ceremony := webauthn.CeremonyContext{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "user", CorrelationID: "security-key"}
	for _, resident := range []bool{false, true} {
		_, _ = protocol.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: ceremony, Origin: "https://example.com", UserHandle: bytes.Repeat([]byte{3}, 32), ResidentKeyRequired: resident})
		participant, err := native.SecurityKeyRegistrationCreation(capture.creation)
		if resident {
			if err == nil || participant != nil {
				t.Fatal("primary resident-required passkey entered security-key enrollment")
			}
			continue
		}
		if err != nil || participant == nil {
			t.Fatal("genuine non-discoverable creation rejected", err)
		}
		if passkey, err := native.RegistrationCreation(capture.creation); err == nil || passkey != nil {
			t.Fatal("security-key creation silently entered primary passkey enrollment")
		}
		fields, err := participant.Fields()
		if err != nil || len(fields) != 1 || fields[0].Name != registrationField {
			t.Fatal("original opaque creation lost its command intent", err)
		}
		participant.Discard()
	}
	ceremony.ActorID = "transport"
	_, _ = protocol.BeginAssertion(ctx, webauthn.BeginAssertionRequest{Context: ceremony, Origin: "https://example.com", UserHandle: bytes.Repeat([]byte{3}, 32), AllowedCredentials: [][]byte{[]byte("enrolled-factor")}})
	scope := SecurityKeyContinuationScope{ContinuationID: "AgICAgICAgICAgICAgICAg", PreAuthID: "AwMDAwMDAwMDAwMDAwMDAw"}
	assertion, err := native.SecurityKeyAssertionCreation(capture.creation, scope)
	if err != nil || assertion == nil {
		t.Fatal("genuine identified assertion rejected", err)
	}
	if err := assertion.Generate(ctx, time.Now().UTC()); err != nil {
		t.Fatal("genuine options did not generate once", err)
	}
	if err := assertion.Generate(ctx, time.Now().UTC()); err == nil {
		t.Fatal("options generated twice")
	}
	if _, challenge, err := assertion.Result(identity.CommandResult{Outcome: identity.CommitOutcomeUnknown}); err == nil || challenge.Transfer(ctx, func(context.Context, []byte) error { t.Fatal("unknown outcome revealed challenge"); return nil }) == nil {
		t.Fatal("unknown parent returned challenge custody")
	}
	assertion.Discard()
	if p, err := native.SecurityKeyAssertionCreation(capture.creation, SecurityKeyContinuationScope{}); err == nil || p != nil {
		t.Fatal("missing original child/browser scope accepted")
	}
	if p, err := native.SecurityKeyRegistrationFinalization(webauthn.RegistrationTransition{}); err == nil || p != nil {
		t.Fatal("caller-assembled registration accepted")
	}
	if p, err := native.SecurityKeyAssertionFinalization(webauthn.AssertionTransition{}, scope); err == nil || p != nil {
		t.Fatal("caller-assembled assertion accepted")
	}
}

func TestSecurityKeyParticipantRequiresExactMFAContinuation(t *testing.T) {
	scope := SecurityKeyContinuationScope{ContinuationID: "AgICAgICAgICAgICAgICAg", PreAuthID: "AwMDAwMDAwMDAwMDAwMDAw"}
	protocol := webauthn.CeremonyContext{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "transport", CorrelationID: "correlation"}
	op := securityKeyOperation(securityKeyAssertVerify)
	fields, err := assertionFields([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: protocol.CommandID, TenantID: protocol.TenantID, AnonymousFlowID: string(scope.PreAuthID), ActorID: protocol.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, PolicyID: "policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: protocol.CorrelationID}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: securityKeyDescriptor(), Operation: op}, MFACompletion: &kernel.MFACompletionPlan{ID: scope.ContinuationID, UserID: protocol.UserID, ScopeDigest: [32]byte{1}, PolicyVersion: 1, FactorVersion: 1, ContinuationVersion: 1}, Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1"}}
	if err = validateSecurityKey(command, plan, protocol, [32]byte{1}, securityKeyAssertVerify, scope, SecurityKeyStepUpScope{}); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*kernel.CommandPlan){
		"missing continuation": func(p *kernel.CommandPlan) { p.MFACompletion = nil },
		"foreign continuation": func(p *kernel.CommandPlan) { p.MFACompletion.ID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"foreign user":         func(p *kernel.CommandPlan) { p.MFACompletion.UserID = "other" },
		"passkey owner":        func(p *kernel.CommandPlan) { p.Feature.Contributor = registrationDescriptor() },
		"foreign lifecycle":    func(p *kernel.CommandPlan) { p.Lifecycle.EventType = "passkey.created.v1" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := plan
			feature, completion, lifecycle := *plan.Feature, *plan.MFACompletion, *plan.Lifecycle
			changed.Feature, changed.MFACompletion, changed.Lifecycle = &feature, &completion, &lifecycle
			mutate(&changed)
			if validateSecurityKey(command, changed, protocol, [32]byte{1}, securityKeyAssertVerify, scope, SecurityKeyStepUpScope{}) == nil {
				t.Fatal("foreign MFA parent accepted")
			}
		})
	}
}
