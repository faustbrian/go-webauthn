package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestSecurityKeyAdminRemovalRequiresDistinctAdministratorAndExactParent(t *testing.T) {
	native := &Store{pool: &database.Pool{}, config: func() Config { return Config{} }}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", CorrelationID: "reset"}
	valid := SecurityKeyAdminRemovalRequest{Context: scope, RPID: "example.com", CredentialID: []byte("key")}
	for name, input := range map[string]SecurityKeyAdminRemovalRequest{
		"self actor":     {Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "reset"}, RPID: "example.com", CredentialID: []byte("key")},
		"anonymous flow": {Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", AnonymousFlowID: "flow", CorrelationID: "reset"}, RPID: "example.com", CredentialID: []byte("key")},
		"no credential":  {Context: scope, RPID: "example.com"},
		"no rp":          {Context: scope, CredentialID: []byte("key")},
	} {
		if removal, err := native.SecurityKeyAdminRemoval(input); err == nil || removal != nil {
			t.Fatal("invalid administrative removal admitted:", name)
		}
	}
	if removal, err := (*Store)(nil).SecurityKeyAdminRemoval(valid); err == nil || removal != nil {
		t.Fatal("nil store admitted removal")
	}
	removal, err := native.SecurityKeyAdminRemoval(valid)
	if err != nil {
		t.Fatal(err)
	}
	op := securityKeyAdminResetOperation()
	b := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "p", PolicyVersion: 1, CorrelationID: "reset", RecordID: "user-a"}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	life := kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 1, AfterVersion: 2}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: securityKeyDescriptor(), Operation: op}, Lifecycle: &life}
	if err := removal.Validate(command, plan); err != nil {
		t.Fatal("exact administrative reset parent rejected", err)
	}
	for name, changed := range map[string]kernel.LifecyclePlan{"event": {EventType: "factor.enrolled.v1", BeforeVersion: 1, AfterVersion: 2}, "skip": {EventType: "factor.reset.v1", BeforeVersion: 1, AfterVersion: 3}, "zero": {EventType: "factor.reset.v1", AfterVersion: 1}} {
		changed := changed
		if err := removal.Validate(command, kernel.CommandPlan{Feature: plan.Feature, Lifecycle: &changed}); err == nil {
			t.Fatal("foreign lifecycle admitted:", name)
		}
	}
	for name, changed := range map[string]identity.FeatureOperation{
		"other operation":  {Owner: "identity/mfa", OperationID: "identity.mfa.disable", SchemaID: "mfa-disable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		"assertion parent": {Owner: "identity/mfa", OperationID: "identity.mfa.security-key-assert-verify", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		"other schema":     {Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset-v2", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	} {
		cb := b
		cb.OperationID, cb.SchemaID = changed.OperationID, changed.SchemaID
		other, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: cb, Operation: changed})
		if err != nil {
			t.Fatal(err)
		}
		if err := removal.Validate(other, kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: securityKeyDescriptor(), Operation: changed}, Lifecycle: &life}); err == nil {
			t.Fatal("foreign operation under the MFA contributor admitted:", name)
		}
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"record":      func(b *identity.CommandBinding) { b.RecordID = "other" },
		"service":     func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"tenant":      func(b *identity.CommandBinding) { b.TenantID = "tenant-b" },
		"user":        func(b *identity.CommandBinding) { b.UserID, b.RecordID = "user-b", "user-b" },
		"actor":       func(b *identity.CommandBinding) { b.ActorID = "admin-b" },
		"correlation": func(b *identity.CommandBinding) { b.CorrelationID = "other" },
	} {
		cb := b
		mutate(&cb)
		other, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: cb, Operation: op})
		if err != nil {
			t.Fatal(err)
		}
		if err := removal.Validate(other, plan); err == nil {
			t.Fatal("foreign parent binding admitted:", name)
		}
	}
	foreign := *plan.Feature
	foreign.Contributor.Owner = "passkey"
	if err := removal.Validate(command, kernel.CommandPlan{Feature: &foreign, Lifecycle: &life}); err == nil {
		t.Fatal("foreign contributor admitted")
	}
	var zero *SecurityKeyAdminRemoval
	if err := zero.Validate(command, plan); err == nil {
		t.Fatal("zero removal validated")
	}
	if err := zero.Apply(t.Context(), kernel.Work{}, nil, command); err == nil {
		t.Fatal("zero removal applied")
	}
	if status, err := zero.Recover(t.Context(), kernel.RecoveryWork{}, nil); err == nil || status != kernel.RecoveryUnknown {
		t.Fatal("zero removal certified recovery")
	}
}
