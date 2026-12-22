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
