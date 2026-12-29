//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// securityKeySelfRemovalOwner is the registered factor-management parent of
// the account holder's own security-key removal. Proof, factor erasure and
// sessions belong to the MFA owner and are not simulated here. It applies and
// checks the protocol removal and advances the factor authority, as the MFA
// owner must.
type securityKeySelfRemovalOwner struct {
	removal   *webauthnpg.SecurityKeySelfRemoval
	op        identity.FeatureOperation
	command   identity.Command
	denyCheck bool
	applied   int
	applyErr  error
}

func (*securityKeySelfRemovalOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (p *securityKeySelfRemovalOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}
func (p *securityKeySelfRemovalOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return p.removal.Validate(c, plan)
}
func (p *securityKeySelfRemovalOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.removal.Apply(ctx, w, p, c); err != nil {
		p.applyErr = err
		return identity.FeatureReceipt{}, err
	}
	p.applied++
	b, _, _, err := w.FeatureScope(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := w.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND version=1`, string(b.TenantID), string(b.UserID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.op, BeforeVersion: 1, AfterVersion: 2}, nil
}
func (p *securityKeySelfRemovalOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.removal.Check(ctx, w, p, c); err != nil {
		return err
	}
	if p.denyCheck {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeySelfRemovalOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.removal.Recover(ctx, w, p)
}

func securityKeySelfRemovalTestOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-security-key-remove", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func securityKeySelfDisableTestOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable", SchemaID: "mfa-security-key-disable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type securityKeySelfRemovalRun struct {
	owner  *securityKeySelfRemovalOwner
	plan   kernel.CommandPlan
	coord  *kernel.Coordinator
	b      identity.CommandBinding
	result identity.CommandResult
	err    error
}

func runSecurityKeySelfRemoval(t *testing.T, f *securityKeyAssertionFixture, tenant identity.TenantID, user identity.UserID, credential []byte, denyCheck bool) *securityKeySelfRemovalRun {
	t.Helper()
	return runSecurityKeySelfRemovalFor(t, f, tenant, user, credential, denyCheck, false)
}

// runSecurityKeySelfRemovalFor runs the factor-management parent, or with
// disable the MFA disable parent.
func runSecurityKeySelfRemovalFor(t *testing.T, f *securityKeyAssertionFixture, tenant identity.TenantID, user identity.UserID, credential []byte, denyCheck, disable bool) *securityKeySelfRemovalRun {
	t.Helper()
	installFactorResetHistory(t, f)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := webauthn.CeremonyContext{CommandID: id, TenantID: tenant, UserID: user, ActorID: identity.ActorID(user), CorrelationID: "security-key-self-removal"}
	request := webauthnpg.SecurityKeySelfRemovalRequest{Context: scope, RPID: "example.com", CredentialID: credential}
	removal, err := f.parent.Store.SecurityKeySelfRemoval(request)
	op := securityKeySelfRemovalTestOperation()
	if disable {
		removal, err = f.parent.Store.SecurityKeySelfDisable(request)
		op = securityKeySelfDisableTestOperation()
	}
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: id, TenantID: tenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1,
		PolicyID: "security-key-self-removal", PolicyVersion: 1, CorrelationID: scope.CorrelationID, RecordID: string(user)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "factor.action", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "remove"}}}})
	if err != nil {
		t.Fatal(err)
	}
	run := &securityKeySelfRemovalRun{owner: &securityKeySelfRemovalOwner{removal: removal, op: op, command: command, denyCheck: denyCheck}, b: b}
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, auditing, lifecycle, run.owner})
	if err != nil {
		t.Fatal(err)
	}
	if run.coord, err = kernel.NewCoordinator(f.pool, registry, f.parent.config); err != nil {
		t.Fatal(err)
	}
	life := kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: 1, AfterVersion: 2}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "factor_authority", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "factor_authority", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "factor_authority", seed)
	if err != nil {
		t.Fatal(err)
	}
	declaration := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "factor_authority", Feature: &kernel.FeatureRegistration{Contributor: run.owner.Descriptor(), Operation: op}, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	if run.plan, err = run.coord.PrepareCommandPlan(b, command, declaration); err != nil {
		t.Fatal(err)
	}
	run.result, run.err = run.execute(f.ctx)
	return run
}

func (r *securityKeySelfRemovalRun) execute(ctx context.Context) (identity.CommandResult, error) {
	reservation, result, err := r.coord.ReserveCommand(ctx, r.b, r.owner.command, r.plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	w, err := r.coord.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{Binding: r.b, Outcome: identity.CommitOutcomeUnknown}, err
	}
	defer r.coord.Abort(w, identity.UnavailableError{})
	provisional, err := r.coord.ApplyFeature(ctx, w, r.owner.command)
	if err != nil {
		return r.coord.Abort(w, err)
	}
	return r.coord.Commit(w, provisional)
}

func (f *securityKeyAssertionFixture) selfRemovalState(t *testing.T) (int, bool, int) {
	t.Helper()
	var version, effects int
	var keyed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::integer,COALESCE(record->>'PublicKey','')<>'',(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.mfa.factor-update') FROM webauthn.credentials WHERE credential_id=$1`, f.id).Scan(&version, &keyed, &effects); err != nil {
		t.Fatal(err)
	}
	return version, keyed, effects
}

// The account holder's own factor management revokes its security key in the
// parent's Work exactly as an administrative reset does: the public key is
// erased under a terminal successor, one effect is recorded and a later
// genuine assertion cannot verify. Final denial, a foreign user or tenant, a
// repeat and a request naming another actor change nothing further.
func TestSecurityKeySelfRemovalPostgres(t *testing.T) {
	t.Run("commit-and-replay", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		run := runSecurityKeySelfRemoval(t, f, "tenant-a", "user-a", f.id, false)
		if run.err != nil || run.result.Outcome != identity.CommitOutcomeCommitted || run.owner.applied != 1 {
			t.Fatal("self removal did not commit", run.result.Outcome, run.err)
		}
		if version, keyed, effects := f.selfRemovalState(t); version != 2 || keyed || effects != 1 {
			t.Fatal("self removal did not erase the key under one effect", version, keyed, effects)
		}
		replay, err := run.execute(f.ctx)
		if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Binding != run.result.Binding || run.owner.applied != 1 {
			t.Fatal("exact replay re-applied self removal", replay.Outcome, err)
		}
		ceremonyID, challenge := f.begin(t)
		f.parent.lastAssertion = nil
		request := f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 2)
		if _, err := f.service.VerifyAssertion(f.ctx, request); err == nil || f.parent.lastAssertion != nil {
			t.Fatal("a self-removed security key still verified", err)
		}
		again := runSecurityKeySelfRemoval(t, f, "tenant-a", "user-a", f.id, false)
		var denied webauthn.Denied
		if again.err == nil || !errors.As(again.owner.applyErr, &denied) {
			t.Fatal("a second removal of a revoked key did not deny", again.err, again.owner.applyErr)
		}
		if version, keyed, effects := f.selfRemovalState(t); version != 2 || keyed || effects != 1 {
			t.Fatal("repeats changed self-removal state", version, keyed, effects)
		}
	})

	t.Run("final-check-denial", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		run := runSecurityKeySelfRemoval(t, f, "tenant-a", "user-a", f.id, true)
		if run.err == nil || run.result.Outcome == identity.CommitOutcomeCommitted || run.owner.applied != 1 {
			t.Fatal("final denial committed self removal", run.result.Outcome, run.err)
		}
		if version, keyed, effects := f.selfRemovalState(t); version != 1 || !keyed || effects != 0 {
			t.Fatal("final denial left self-removal effects", version, keyed, effects)
		}
	})

	t.Run("foreign-user-and-tenant", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-b','active',1)`); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			tenant identity.TenantID
			user   identity.UserID
		}{{"tenant-a", "user-b"}, {"tenant-b", "user-a"}} {
			run := runSecurityKeySelfRemoval(t, f, c.tenant, c.user, f.id, false)
			var denied webauthn.Denied
			if run.err == nil || !errors.As(run.owner.applyErr, &denied) || run.owner.applied != 0 {
				t.Fatal("self removal reached another user's key", c, run.err, run.owner.applyErr)
			}
		}
		if version, keyed, effects := f.selfRemovalState(t); version != 1 || !keyed || effects != 0 {
			t.Fatal("foreign self removal changed the key", version, keyed, effects)
		}
	})

	t.Run("admin-parent-rejected", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		id, _ := identity.NewCommandID()
		removal, err := f.parent.Store.SecurityKeySelfRemoval(webauthnpg.SecurityKeySelfRemovalRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "self"}, RPID: "example.com", CredentialID: f.id})
		if err != nil {
			t.Fatal(err)
		}
		admin := securityKeyAdminResetTestOperation()
		b := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: admin.OperationID, SchemaID: admin.SchemaID, SchemaVersion: 1,
			PolicyID: "security-key-self-removal", PolicyVersion: 1, CorrelationID: "self", RecordID: "user-a"}
		command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: admin})
		if err != nil {
			t.Fatal(err)
		}
		descriptor := kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
		for _, event := range []string{"factor.reset.v1", "factor.removed.v1"} {
			plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: descriptor, Operation: admin}, Lifecycle: &kernel.LifecyclePlan{EventType: event, BeforeVersion: 1, AfterVersion: 2}}
			if removal.Validate(command, plan) == nil {
				t.Fatal("self removal accepted the administrative reset parent", event)
			}
		}
	})

	t.Run("disable-parent", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		run := runSecurityKeySelfRemovalFor(t, f, "tenant-a", "user-a", f.id, false, true)
		if run.err != nil || run.result.Outcome != identity.CommitOutcomeCommitted || run.owner.applied != 1 {
			t.Fatal("self disable did not commit", run.result.Outcome, run.err)
		}
		var version, effects int
		var keyed bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::integer,COALESCE(record->>'PublicKey','')<>'',(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.mfa.disable' AND record_id='user-a') FROM webauthn.credentials WHERE credential_id=$1`, f.id).Scan(&version, &keyed, &effects); err != nil {
			t.Fatal(err)
		}
		if version != 2 || keyed || effects != 1 {
			t.Fatal("self disable did not erase the key under one disable effect", version, keyed, effects)
		}
	})

	t.Run("parents-are-not-interchangeable", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		descriptor := kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
		for _, c := range []struct {
			disable bool
			op      identity.FeatureOperation
		}{{false, securityKeySelfDisableTestOperation()}, {true, securityKeySelfRemovalTestOperation()}} {
			id, _ := identity.NewCommandID()
			request := webauthnpg.SecurityKeySelfRemovalRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "self"}, RPID: "example.com", CredentialID: f.id}
			removal, err := f.parent.Store.SecurityKeySelfRemoval(request)
			if c.disable {
				removal, err = f.parent.Store.SecurityKeySelfDisable(request)
			}
			if err != nil {
				t.Fatal(err)
			}
			b := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: c.op.OperationID, SchemaID: c.op.SchemaID, SchemaVersion: 1,
				PolicyID: "security-key-self-removal", PolicyVersion: 1, CorrelationID: "self", RecordID: "user-a"}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: c.op})
			if err != nil {
				t.Fatal(err)
			}
			plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: descriptor, Operation: c.op}, Lifecycle: &kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: 1, AfterVersion: 2}}
			if removal.Validate(command, plan) == nil {
				t.Fatal("a self-removal participant accepted the other parent", c.disable)
			}
		}
	})

	t.Run("other-actor-rejected", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		id, _ := identity.NewCommandID()
		if _, err := f.parent.Store.SecurityKeySelfRemoval(webauthnpg.SecurityKeySelfRemovalRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", CorrelationID: "admin"}, RPID: "example.com", CredentialID: f.id}); err == nil {
			t.Fatal("another actor was admitted to self removal")
		}
	})
}
