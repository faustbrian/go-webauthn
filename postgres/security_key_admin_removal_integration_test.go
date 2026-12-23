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

// securityKeyAdminResetOwner is the registered administrative MFA reset
// parent. The approval and factor erasure belong to the MFA owner and are not
// simulated here. It applies and checks the protocol removal, then advances the
// factor authority and records that action for the kernel's factor-reset
// cascade, as the MFA owner must before the reset can commit.
type securityKeyAdminResetOwner struct {
	removal   *webauthnpg.SecurityKeyAdminRemoval
	command   identity.Command
	policy    kernel.FactorResetCascadePolicy
	denyCheck bool
	applied   int
	applyErr  error
}

func (*securityKeyAdminResetOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyAdminResetOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyAdminResetTestOperation()}
}
func (p *securityKeyAdminResetOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return p.removal.Validate(c, plan)
}
func (p *securityKeyAdminResetOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.removal.Apply(ctx, w, p, c); err != nil {
		p.applyErr = err
		return identity.FeatureReceipt{}, err
	}
	p.applied++
	receipt := identity.FeatureReceipt{Operation: securityKeyAdminResetTestOperation(), BeforeVersion: 1, AfterVersion: 2}
	b, _, _, err := w.FeatureScope(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := w.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND version=1`, string(b.TenantID), string(b.UserID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := w.RecordAdminMFAResetFactorAction(ctx, p, c, receipt, p.policy); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return receipt, nil
}

// installFactorResetHistory adds the kernel's status, identifier-removal and
// factor-reset cascade history on top of the base fixture schema, plus a
// minimal stand-in for the MFA owner's factor authority row of each user.
func installFactorResetHistory(t *testing.T, f *securityKeyAssertionFixture) {
	t.Helper()
	var installed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity_mfa.factor_authorities') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if !installed {
		base, err := (kernel.MigrationSource{}).Load(f.ctx)
		if err != nil || len(base) == 0 {
			t.Fatal("kernel base history", err)
		}
		v := base[len(base)-1].Version()
		history, err := (kernel.FactorResetCascadeMigrationSource{Base: kernel.IdentifierRemovalCascadeMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: v + 1}, Version: v + 2}, Version: v + 3, ValidationVersion: v + 4}).Load(f.ctx)
		if err != nil {
			t.Fatal("factor reset history", err)
		}
		for _, step := range history {
			if step.Version() > v {
				if _, err = f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
					t.Fatal("factor reset migration", step.Name(), err)
				}
			}
		}
		if _, err = f.pool.Raw().Exec(f.ctx, `CREATE SCHEMA identity_mfa; CREATE TABLE identity_mfa.factor_authorities(tenant_id identity.directory_id NOT NULL, user_id identity.directory_id NOT NULL, version identity.version NOT NULL, PRIMARY KEY(tenant_id,user_id), FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id))`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version) SELECT tenant_id,user_id,1 FROM identity.users ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
}

func securityKeyAdminResetPolicy(t *testing.T) kernel.FactorResetCascadePolicy {
	t.Helper()
	c := kernel.FactorResetCascadeConfig{PolicyVersion: 1, MaximumDuration: time.Hour, ConsumerContracts: map[string]kernel.StatusConsumerContract{}}
	for i, consumer := range identity.FactorResetConsumers() {
		c.ConsumerContracts[consumer] = kernel.StatusConsumerContract{Version: uint32(i + 1), Fingerprint: [32]byte{byte(i + 1)}}
	}
	p, err := kernel.NewFactorResetCascadePolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func (p *securityKeyAdminResetOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.removal.Check(ctx, w, p, c); err != nil {
		return err
	}
	if p.denyCheck {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyAdminResetOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.removal.Recover(ctx, w, p)
}

func securityKeyAdminResetTestOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type securityKeyAdminResetRun struct {
	owner  *securityKeyAdminResetOwner
	plan   kernel.CommandPlan
	coord  *kernel.Coordinator
	b      identity.CommandBinding
	result identity.CommandResult
	err    error
}

func runSecurityKeyAdminReset(t *testing.T, f *securityKeyAssertionFixture, target identity.UserID, credential []byte, denyCheck bool) *securityKeyAdminResetRun {
	t.Helper()
	return runSecurityKeyAdminResetIn(t, f, "tenant-a", target, credential, denyCheck)
}

func runSecurityKeyAdminResetIn(t *testing.T, f *securityKeyAssertionFixture, tenant identity.TenantID, target identity.UserID, credential []byte, denyCheck bool) *securityKeyAdminResetRun {
	t.Helper()
	installFactorResetHistory(t, f)
	policy := securityKeyAdminResetPolicy(t)
	policyField, err := kernel.FactorResetCascadePolicyField(policy)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := webauthn.CeremonyContext{CommandID: id, TenantID: tenant, UserID: target, ActorID: "admin-a", CorrelationID: "security-key-admin-reset"}
	removal, err := f.parent.Store.SecurityKeyAdminRemoval(webauthnpg.SecurityKeyAdminRemovalRequest{Context: scope, RPID: "example.com", CredentialID: credential})
	if err != nil {
		t.Fatal(err)
	}
	op := securityKeyAdminResetTestOperation()
	b := identity.CommandBinding{CommandID: id, TenantID: tenant, UserID: target, ActorID: "admin-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1,
		PolicyID: "security-key-admin-reset", PolicyVersion: 1, CorrelationID: scope.CorrelationID, RecordID: string(target)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "reset.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "lost key"}}, policyField}})
	if err != nil {
		t.Fatal(err)
	}
	run := &securityKeyAdminResetRun{owner: &securityKeyAdminResetOwner{removal: removal, command: command, policy: policy, denyCheck: denyCheck}, b: b}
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
	life := kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 1, AfterVersion: 2}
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

func (r *securityKeyAdminResetRun) execute(ctx context.Context) (identity.CommandResult, error) {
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

func (f *securityKeyAssertionFixture) adminRemovalState(t *testing.T) (int, bool, int) {
	t.Helper()
	var version, effects int
	var keyed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::integer,COALESCE(record->>'PublicKey','')<>'',(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.admin.mfa-reset') FROM webauthn.credentials WHERE credential_id=$1`, f.id).Scan(&version, &keyed, &effects); err != nil {
		t.Fatal(err)
	}
	return version, keyed, effects
}

// An approved administrative MFA reset revokes the target user's security key
// in the parent's Work: the public key is erased under a terminal successor,
// one effect is recorded and a later genuine assertion cannot verify. Final
// denial, a foreign user and replays change nothing further.
func TestSecurityKeyAdminRemovalPostgres(t *testing.T) {
	t.Run("commit-and-replay", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		run := runSecurityKeyAdminReset(t, f, "user-a", f.id, false)
		if run.err != nil || run.result.Outcome != identity.CommitOutcomeCommitted || run.owner.applied != 1 {
			t.Fatal("administrative removal did not commit", run.result.Outcome, run.err)
		}
		if version, keyed, effects := f.adminRemovalState(t); version != 2 || keyed || effects != 1 {
			t.Fatal("removal did not erase the key under one effect", version, keyed, effects)
		}
		replay, err := run.execute(f.ctx)
		if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Binding != run.result.Binding || run.owner.applied != 1 {
			t.Fatal("exact replay re-applied removal", replay.Outcome, err)
		}
		ceremonyID, challenge := f.begin(t)
		f.parent.lastAssertion = nil
		request := f.request(t, ceremonyID, assertionResponse(t, f.signer, f.id, f.handle, challenge, 0x05, 2), 2)
		if verified, err := f.service.VerifyAssertion(f.ctx, request); err == nil || f.parent.lastAssertion != nil {
			t.Fatal("revoked security key still verified or reached the MFA parent", err)
		} else if _, ok := verified.Credential(); ok {
			t.Fatal("revoked security key returned a credential")
		}
		if got := f.read(t, ceremonyID, request.Context.CommandID); got.version != 2 || got.uses != 0 || got.state != "issued" || got.consumed != 0 {
			t.Fatalf("revoked-key assertion changed the child or credential: %+v", got)
		}
		again := runSecurityKeyAdminReset(t, f, "user-a", f.id, false)
		var denied webauthn.Denied
		if again.err == nil || !errors.As(again.owner.applyErr, &denied) {
			t.Fatal("second removal of a revoked key did not deny", again.err, again.owner.applyErr)
		}
		if version, keyed, effects := f.adminRemovalState(t); version != 2 || keyed || effects != 1 {
			t.Fatal("replays changed removal state", version, keyed, effects)
		}
	})

	t.Run("final-check-denial", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		run := runSecurityKeyAdminReset(t, f, "user-a", f.id, true)
		if run.err == nil || run.result.Outcome == identity.CommitOutcomeCommitted || run.owner.applied != 1 {
			t.Fatal("final denial committed removal", run.result.Outcome, run.err)
		}
		if version, keyed, effects := f.adminRemovalState(t); version != 1 || !keyed || effects != 0 {
			t.Fatal("final denial left removal effects", version, keyed, effects)
		}
	})

	t.Run("foreign-user", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-b','active',1)`); err != nil {
			t.Fatal(err)
		}
		run := runSecurityKeyAdminReset(t, f, "user-b", f.id, false)
		var denied webauthn.Denied
		if run.err == nil || !errors.As(run.owner.applyErr, &denied) || run.owner.applied != 0 {
			t.Fatal("removal reached another user's key", run.err, run.owner.applyErr)
		}
		if version, keyed, effects := f.adminRemovalState(t); version != 1 || !keyed || effects != 0 {
			t.Fatal("foreign removal changed the key", version, keyed, effects)
		}
	})

	t.Run("foreign-tenant", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		run := runSecurityKeyAdminResetIn(t, f, "tenant-b", "user-a", f.id, false)
		var denied webauthn.Denied
		if run.err == nil || !errors.As(run.owner.applyErr, &denied) {
			t.Fatal("removal crossed tenants", run.err, run.owner.applyErr)
		}
		if version, keyed, effects := f.adminRemovalState(t); version != 1 || !keyed || effects != 0 {
			t.Fatal("foreign-tenant removal changed the key", version, keyed, effects)
		}
	})

	// A primary passkey carries no MFA security-key registration provenance, a
	// resident-key registration effect is not security-key provenance either,
	// and neither is a non-resident effect of another purpose: removing the
	// purpose predicate from both Apply and Check makes that last case fail.
	t.Run("primary-passkey-fenced-out", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		for _, c := range []struct {
			name, id string
			effect   bool
			purpose  string
		}{{"no-security-key-effect", "primary-passkey", false, ""}, {"resident-key-effect", "resident-passkey", true, ""}, {"passkey-purpose-effect", "purpose-passkey", true, "identity.passkey.register-verify"}} {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			effectCommand, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			type statement struct {
				sql  string
				args []any
			}
			statements := []statement{
				{`CREATE TEMP TABLE cloned_credential ON COMMIT DROP AS SELECT * FROM webauthn.credentials WHERE credential_id=$1`, []any{f.id}},
				{`UPDATE cloned_credential SET credential_id=$1,record=jsonb_set(record,'{ID}',to_jsonb(encode($1,'base64')))`, []any{[]byte(c.id)}},
				{`INSERT INTO webauthn.credentials SELECT * FROM cloned_credential`, nil},
			}
			if c.effect {
				statements = append(statements,
					statement{`CREATE TEMP TABLE cloned_effect ON COMMIT DROP AS SELECT * FROM webauthn.effects WHERE purpose='identity.mfa.security-key-register-verify' AND after_credential->>'ID'=encode($1,'base64')`, []any{f.id}},
					statement{`UPDATE cloned_effect SET command_id=$2,after_credential=jsonb_set(after_credential,'{ID}',to_jsonb(encode($1,'base64'))),ceremony=CASE WHEN $3='' THEN jsonb_set(ceremony,'{Intent,ResidentKeyRequired}','true'::jsonb) ELSE ceremony END,purpose=CASE WHEN $3='' THEN purpose ELSE $3 END`, []any{[]byte(c.id), string(effectCommand), c.purpose}},
					statement{`INSERT INTO webauthn.effects SELECT * FROM cloned_effect`, nil})
			}
			for _, st := range statements {
				if _, err := tx.Exec(f.ctx, st.sql, st.args...); err != nil {
					_ = tx.Rollback(f.ctx)
					t.Fatal("seed passkey-shaped credential", c.name, err)
				}
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			run := runSecurityKeyAdminReset(t, f, "user-a", []byte(c.id), false)
			var denied webauthn.Denied
			if run.err == nil || !errors.As(run.owner.applyErr, &denied) {
				t.Fatal("administrative reset erased a primary passkey:", c.name, run.err, run.owner.applyErr)
			}
			var keyed bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(record->>'PublicKey','')<>'' AND version=1 FROM webauthn.credentials WHERE credential_id=$1`, []byte(c.id)).Scan(&keyed); err != nil || !keyed {
				t.Fatal("passkey changed", c.name, err)
			}
		}
	})

	t.Run("self-actor-rejected", func(t *testing.T) {
		f := newSecurityKeyAssertionFixture(t)
		id, _ := identity.NewCommandID()
		if _, err := f.parent.Store.SecurityKeyAdminRemoval(webauthnpg.SecurityKeyAdminRemovalRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "self"}, RPID: "example.com", CredentialID: f.id}); err == nil {
			t.Fatal("self-service actor admitted to administrative removal")
		}
	})
}
