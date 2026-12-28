//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

type securityKeyOwner struct {
	command        identity.Command
	store          *webauthnpg.Store
	creation       *webauthnpg.SecurityKeyCreation
	finalization   *webauthnpg.SecurityKeyFinalization
	op             identity.FeatureOperation
	life           kernel.LifecyclePlan
	fail           bool
	child          *kernel.CapabilityPlan
	completion     *kernel.MFACompletionPlan
	denyCheck      bool
	applied        bool
	checked        bool
	accessorDenied bool
	entered        bool
	applyError     error
	plan           kernel.CommandPlan
}

func (*securityKeyOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (p *securityKeyOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}
func (p *securityKeyOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return webauthn.Denied{}
	}
	if p.creation != nil {
		return p.creation.Validate(c, plan)
	}
	return p.finalization.Validate(c, plan)
}
func (p *securityKeyOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.entered = true
	var err error
	if p.creation != nil {
		err = p.creation.Apply(ctx, w, p, c)
	} else {
		err = p.finalization.Apply(ctx, w, p, c)
	}
	if err != nil {
		p.applyError = err
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	if p.fail {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	return identity.FeatureReceipt{Operation: p.op, BeforeVersion: p.life.BeforeVersion, AfterVersion: p.life.AfterVersion}, nil
}
func (p *securityKeyOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.creation != nil {
		return p.creation.Check(ctx, w, p, c)
	}
	if p.completion != nil {
		_, _, err := w.MFACompletionConsumption(p)
		p.accessorDenied = err != nil
		if !p.accessorDenied {
			return identity.ForbiddenError{}
		}
	}
	if err := p.finalization.Check(ctx, w, p, c); err != nil {
		return err
	}
	p.checked = true
	if p.denyCheck {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyOwner) ValidateMFACompletion(c identity.Command, child kernel.CapabilityPlan, completion kernel.MFACompletionPlan) error {
	if c != p.command || p.child == nil || p.completion == nil || child != *p.child || completion != *p.completion {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.store.RecoverSecurityKey(ctx, w, p)
}

type securityKeyParentStore struct {
	*webauthnpg.Store
	pool          *database.Pool
	config        kernel.CoordinatorConfig
	fail          bool
	scope         webauthnpg.SecurityKeyContinuationScope
	finalizations int
	lastError     error
	child         *kernel.CapabilityPlan
	denyCheck     bool
	lastAssertion *securityKeyOwner
}

func (s *securityKeyParentStore) execute(ctx context.Context, p *securityKeyOwner, scope webauthn.CeremonyContext, fields []identity.FeatureField) (identity.CommandResult, error) {
	b := identity.CommandBinding{CommandID: scope.CommandID, TenantID: scope.TenantID, UserID: scope.UserID, ActorID: scope.ActorID, ActorKind: authorization.SubjectUser, OperationID: p.op.OperationID, SchemaID: p.op.SchemaID, SchemaVersion: 1, PolicyID: "security-key-test", PolicyVersion: 1, CorrelationID: scope.CorrelationID, RecordID: string(scope.CommandID)}
	if p.op.RecordRequirement == identity.FeatureRecordOmitted {
		b.RecordID = ""
	}
	if p.op.SubjectRequirement == identity.FeatureSubjectAnonymousFlow {
		b.UserID, b.RecordID, b.AnonymousFlowID, b.ActorKind = "", "", string(s.scope.PreAuthID), authorization.SubjectServiceAccount
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: p.op, Fields: fields})
	if err != nil {
		return identity.CommandResult{}, err
	}
	p.command, p.store, p.fail = command, s.Store, s.fail
	directory, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: 5 * time.Second})
	if err != nil {
		return identity.CommandResult{}, err
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return identity.CommandResult{}, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return identity.CommandResult{}, err
	}
	contributors := []kernel.Contributor{directory, auditing, lifecycle, p}
	if p.child != nil {
		contributors = append(contributors, capabilitypg.NewParticipant())
	}
	registry, err := kernel.NewContributorRegistry(contributors)
	if err != nil {
		return identity.CommandResult{}, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config)
	if err != nil {
		return identity.CommandResult{}, err
	}
	actorKind, aggregate := audit.ActorHuman, b.RecordID
	if b.ActorKind == authorization.SubjectServiceAccount {
		actorKind, aggregate = audit.ActorService, b.AnonymousFlowID
	}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	subjectType := "factor"
	if p.child != nil {
		subjectType = "authentication_attempt"
	}
	if p.op.RecordRequirement == identity.FeatureRecordOmitted && p.op.SubjectRequirement == identity.FeatureSubjectUser {
		// A record-free step-up challenge audits its user.
		subjectType, aggregate = "user", string(b.UserID)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: actorKind, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subjectType, ID: aggregate}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subjectType, "aggregate.id": aggregate, "aggregate.before_version": strconv.FormatUint(p.life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(p.life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, p.op, subjectType, seed)
	if err != nil {
		return identity.CommandResult{}, err
	}
	declaration := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: subjectType, Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.op}, Lifecycle: &p.life, Capability: p.child, MFACompletion: p.completion, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	if p.completion != nil {
		p.plan = declaration
		plan, err := coordinator.PrepareFeaturePreparationPlan(command, declaration)
		if err != nil {
			return identity.CommandResult{}, fmt.Errorf("prepare assertion fixture: %w", err)
		}
		return coordinator.ExecutePreparedFeature(ctx, command, plan)
	}
	plan, err := coordinator.PrepareCommandPlan(b, command, declaration)
	if err != nil {
		return identity.CommandResult{}, fmt.Errorf("prepare protocol parent: %w", err)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	if p.creation != nil {
		var now time.Time
		if err = s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return identity.CommandResult{}, err
		}
		if err = p.creation.Generate(ctx, now); err != nil {
			return identity.CommandResult{}, err
		}
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, fmt.Errorf("begin protocol parent: %w", err)
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return coordinator.Abort(w, err)
	}
	return coordinator.Commit(w, provisional)
}

func securityKeyTestOperation(name string, anonymous bool) identity.FeatureOperation {
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa." + name, SchemaID: "mfa-" + name, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if anonymous {
		op.RecordRequirement, op.SubjectRequirement = identity.FeatureRecordOmitted, identity.FeatureSubjectAnonymousFlow
	}
	return op
}
func (s *securityKeyParentStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	i, err := input.Intent()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	var participant *webauthnpg.SecurityKeyCreation
	op, life := securityKeyTestOperation("security-key-register-options", false), kernel.LifecyclePlan{EventType: "factor.enrollment-created.v1", AfterVersion: 1}
	if i.Kind == "get" {
		participant, err = s.Store.SecurityKeyAssertionCreation(input, s.scope)
		op, life = securityKeyTestOperation("security-key-assert-options", true), kernel.LifecyclePlan{EventType: "mfa.security-key.challenge-created.v1"}
	} else {
		participant, err = s.Store.SecurityKeyRegistrationCreation(input)
	}
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	defer participant.Discard()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	result, runErr := s.execute(ctx, &securityKeyOwner{creation: participant, op: op, life: life}, i.Context, fields)
	r, ch, err := participant.Result(result)
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	return r, ch, result.Outcome, err
}
func (s *securityKeyParentStore) FinalizeRegistration(ctx context.Context, input webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	s.finalizations++
	participant, err := s.Store.SecurityKeyRegistrationFinalization(input)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	m, _ := input.Mutation()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	result, runErr := s.execute(ctx, &securityKeyOwner{finalization: participant, op: securityKeyTestOperation("security-key-register-verify", false), life: kernel.LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 1, AfterVersion: 2}}, m.Context, fields)
	s.lastError = runErr
	c, err := participant.Result(result)
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	return c, result.Outcome, err
}

// This proves the protocol participant boundary, not the owning MFA service or
// an authenticated session. The later native consumer must prove those owners.
func TestSecurityKeyRegistrationAndOptionsParticipationPostgres(t *testing.T) {
	ctx, pool, config, native := nativeFixture(t)
	history, err := (webauthnpg.SecurityKeyMigrationSource{Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	parent := &securityKeyParentStore{Store: native, pool: pool, config: config, scope: webauthnpg.SecurityKeyContinuationScope{ContinuationID: "AgICAgICAgICAgICAgICAg", PreAuthID: "AwMDAwMDAwMDAwMDAwMDAw"}}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	service, err := webauthn.New(webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1}, ChallengeKey: key, MaximumDuration: 5 * time.Second}, webauthn.Dependencies{Store: parent})
	if err != nil {
		t.Fatal(err)
	}
	fresh := func(actor identity.ActorID) webauthn.CeremonyContext {
		id, e := identity.NewCommandID()
		if e != nil {
			t.Fatal(e)
		}
		return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: actor, CorrelationID: "security-key"}
	}
	handle, id := bytes.Repeat([]byte{4}, 32), []byte("selected-second-factor")
	options, err := service.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: fresh("user-a"), UserHandle: handle, Origin: "https://login.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, _ := options.Ceremony()
	challenge := optionChallenge(t, ctx, options.TransferJSON)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := webauthn.VerifyRegistrationRequest{Context: fresh("user-a"), CeremonyID: ceremony.ID, Origin: "https://login.example.com", Response: registrationResponse(t, signer, id, challenge, 0x45, 1), ExpectedVersion: 1}
	parent.fail = true
	if verified, e := service.VerifyRegistration(ctx, request); e == nil {
		if _, ok := verified.Credential(); ok {
			t.Fatal("post-protocol parent failure returned verified registration")
		}
	}
	if parent.finalizations != 1 {
		t.Fatal("registration fixture did not reach actual parent protocol persistence")
	}
	var consumed, credentials int
	if err = pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM webauthn.ceremonies WHERE consumed_by IS NOT NULL),(SELECT count(*) FROM webauthn.credentials)`).Scan(&consumed, &credentials); err != nil || consumed != 0 || credentials != 0 {
		t.Fatal("failed parent leaked protocol effects", err)
	}
	parent.fail = false
	request.Context = fresh("user-a")
	verified, err := service.VerifyRegistration(ctx, request)
	if err != nil {
		t.Fatalf("genuine root/native registration denied: %v; parent %T %v; callbacks %d", err, parent.lastError, parent.lastError, parent.finalizations)
	}
	credential, ok := verified.Credential()
	if !ok || !bytes.Equal(credential.ID, id) || credential.UserID != "user-a" {
		t.Fatal("verified enrollment metadata missing")
	}
	if replay, e := service.VerifyRegistration(ctx, request); e == nil {
		if _, ok := replay.Credential(); ok {
			t.Fatal("replay returned verified registration")
		}
	}
	assertion, err := service.BeginAssertion(ctx, webauthn.BeginAssertionRequest{Context: fresh("transport"), UserHandle: handle, Origin: "https://login.example.com", AllowedCredentials: [][]byte{id}})
	if err != nil {
		t.Fatal("identified continuation options denied", err)
	}
	assertionCeremony, _ := assertion.Ceremony()
	_ = optionChallenge(t, ctx, assertion.TransferJSON)
	var target, flow string
	if err = pool.Raw().QueryRow(ctx, `SELECT c.user_id,e.anonymous_flow_id FROM webauthn.ceremonies c JOIN webauthn.effects e ON e.ceremony_id=c.ceremony_id WHERE c.ceremony_id=$1`, assertionCeremony.ID).Scan(&target, &flow); err != nil || target != "user-a" || flow != string(parent.scope.PreAuthID) {
		t.Fatal("protocol target and anonymous parent flow conflated", err)
	}
}
