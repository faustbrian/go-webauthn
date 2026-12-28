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

func stepUpScopeFixture() SecurityKeyStepUpScope {
	return SecurityKeyStepUpScope{SessionID: "session-a", SessionVersion: 3, Purpose: "identity.organization.archive", RecordID: "organization-a"}
}

// TestSecurityKeyStepUpCreationAcceptsOnlyIdentifiedSelfAssertions admits a
// genuine identified self assertion under a complete scope, binds the
// intent and the scope digest into its fields, and refuses an incomplete
// scope, a transport actor and caller-assembled transitions.
func TestSecurityKeyStepUpCreationAcceptsOnlyIdentifiedSelfAssertions(t *testing.T) {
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
	native := &Store{pool: &database.Pool{}, config: func() Config { return Config{} }}
	self := webauthn.CeremonyContext{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "user", CorrelationID: "step-up"}
	_, _ = protocol.BeginAssertion(ctx, webauthn.BeginAssertionRequest{Context: self, Origin: "https://example.com", UserHandle: bytes.Repeat([]byte{3}, 32), AllowedCredentials: [][]byte{[]byte("enrolled-factor")}})
	scope := stepUpScopeFixture()
	creation, err := native.SecurityKeyStepUpAssertionCreation(capture.creation, scope)
	if err != nil || creation == nil {
		t.Fatal("a genuine identified self assertion was refused", err)
	}
	fields, err := creation.Fields()
	want := securityKeyStepUpDigest(scope)
	if err != nil || len(fields) != 2 || fields[0].Name != assertionField || fields[1].Name != securityKeyStepUpField || !bytes.Equal(fields[1].Value.Bytes, want[:]) {
		t.Fatal("the step-up fields lost the intent or scope digest", err)
	}
	creation.Discard()
	for name, bad := range map[string]SecurityKeyStepUpScope{
		"no session":        {SessionVersion: 3, Purpose: "identity.organization.archive", RecordID: "organization-a"},
		"zero version":      {SessionID: "session-a", Purpose: "identity.organization.archive", RecordID: "organization-a"},
		"no purpose":        {SessionID: "session-a", SessionVersion: 3, RecordID: "organization-a"},
		"no record":         {SessionID: "session-a", SessionVersion: 3, Purpose: "identity.organization.archive"},
		"record with space": {SessionID: "session-a", SessionVersion: 3, Purpose: "identity.organization.archive", RecordID: "organization a"},
		"record over 128":   {SessionID: "session-a", SessionVersion: 3, Purpose: "identity.organization.archive", RecordID: string(bytes.Repeat([]byte{'r'}, 129))},
	} {
		if p, err := native.SecurityKeyStepUpAssertionCreation(capture.creation, bad); err == nil || p != nil {
			t.Fatal("an incomplete step-up scope was admitted", name)
		}
	}
	transport := self
	transport.ActorID = "transport"
	_, _ = protocol.BeginAssertion(ctx, webauthn.BeginAssertionRequest{Context: transport, Origin: "https://example.com", UserHandle: bytes.Repeat([]byte{3}, 32), AllowedCredentials: [][]byte{[]byte("enrolled-factor")}})
	if p, err := native.SecurityKeyStepUpAssertionCreation(capture.creation, scope); err == nil || p != nil {
		t.Fatal("a login-continuation transport assertion entered the step-up stage")
	}
	if p, err := native.SecurityKeyStepUpAssertionFinalization(webauthn.AssertionTransition{}, scope); err == nil || p != nil {
		t.Fatal("a caller-assembled step-up assertion was admitted")
	}
}

// TestSecurityKeyStepUpParentRequiresExactScopeAndSelf admits only the
// identified self parent whose command carries the intent and this exact
// scope digest, and refuses every other scope, subject or plan.
func TestSecurityKeyStepUpParentRequiresExactScopeAndSelf(t *testing.T) {
	scope := stepUpScopeFixture()
	protocol := webauthn.CeremonyContext{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "user", CorrelationID: "correlation"}
	op := securityKeyOperation(securityKeyStepUpVerify)
	command := func(fields []identity.FeatureField, change func(*identity.CommandBinding)) identity.Command {
		t.Helper()
		b := identity.CommandBinding{CommandID: protocol.CommandID, TenantID: protocol.TenantID, UserID: protocol.UserID, ActorID: protocol.ActorID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: "user", PolicyID: "policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: protocol.CorrelationID}
		if change != nil {
			change(&b)
		}
		c, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	fields, err := securityKeyStepUpFields([32]byte{1}, scope)
	if err != nil {
		t.Fatal(err)
	}
	plan := func() kernel.CommandPlan {
		return kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: securityKeyDescriptor(), Operation: op}, Lifecycle: &kernel.LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: 1, AfterVersion: 2}}
	}
	if err := validateSecurityKey(command(fields, nil), plan(), protocol, [32]byte{1}, securityKeyStepUpVerify, SecurityKeyContinuationScope{}, scope); err != nil {
		t.Fatal("the exact step-up parent was refused", err)
	}
	other := scope
	other.RecordID = "organization-b"
	otherFields, _ := securityKeyStepUpFields([32]byte{1}, other)
	intentOnly, _ := assertionFields([32]byte{1})
	for name, tc := range map[string]struct {
		command      identity.Command
		plan         kernel.CommandPlan
		continuation SecurityKeyContinuationScope
		scope        SecurityKeyStepUpScope
	}{
		"another organization in the command":  {command(otherFields, nil), plan(), SecurityKeyContinuationScope{}, scope},
		"another organization at finalization": {command(fields, nil), plan(), SecurityKeyContinuationScope{}, other},
		"no scope digest":                      {command(intentOnly, nil), plan(), SecurityKeyContinuationScope{}, scope},
		"login continuation scope":             {command(fields, nil), plan(), SecurityKeyContinuationScope{ContinuationID: "AgICAgICAgICAgICAgICAg", PreAuthID: "AwMDAwMDAwMDAwMDAwMDAw"}, scope},
		"service actor":                        {command(fields, func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount }), plan(), SecurityKeyContinuationScope{}, scope},
		"MFA completion plan": {command(fields, nil), func() kernel.CommandPlan {
			p := plan()
			p.MFACompletion = &kernel.MFACompletionPlan{ID: "AgICAgICAgICAgICAgICAg"}
			return p
		}(), SecurityKeyContinuationScope{}, scope},
		"login lifecycle": {command(fields, nil), func() kernel.CommandPlan {
			p := plan()
			p.Lifecycle.EventType = "session.created.v1"
			return p
		}(), SecurityKeyContinuationScope{}, scope},
	} {
		if validateSecurityKey(tc.command, tc.plan, protocol, [32]byte{1}, securityKeyStepUpVerify, tc.continuation, tc.scope) == nil {
			t.Fatal("a foreign step-up parent was admitted", name)
		}
	}
}

// TestSecurityKeyStepUpDigestSeparatesEveryScopeField changes each scope
// field, including a boundary shift between adjacent text fields, and gets a
// different digest every time.
func TestSecurityKeyStepUpDigestSeparatesEveryScopeField(t *testing.T) {
	base := stepUpScopeFixture()
	seen := map[[32]byte]string{securityKeyStepUpDigest(base): "base"}
	for name, change := range map[string]func(*SecurityKeyStepUpScope){
		"session":  func(s *SecurityKeyStepUpScope) { s.SessionID = "session-b" },
		"version":  func(s *SecurityKeyStepUpScope) { s.SessionVersion = 4 },
		"purpose":  func(s *SecurityKeyStepUpScope) { s.Purpose = "identity.organization.delete" },
		"record":   func(s *SecurityKeyStepUpScope) { s.RecordID = "organization-b" },
		"boundary": func(s *SecurityKeyStepUpScope) { s.SessionID, s.Purpose = "session-ai", "dentity.organization.archive" },
	} {
		s := base
		change(&s)
		d := securityKeyStepUpDigest(s)
		if prior, dup := seen[d]; dup {
			t.Fatal("two scopes share a digest", name, prior)
		}
		seen[d] = name
	}
}
