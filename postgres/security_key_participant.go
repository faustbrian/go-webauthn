package postgres

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SecurityKeyContinuationScope fixes the original MFA child and browser flow.
// This metadata grants no authority: the MFA parent must authenticate the child,
// original primary/browser custody, policy, selected factor and shared budget.
// The protocol ceremony remains identified even though that parent is anonymous.
type SecurityKeyContinuationScope struct {
	ContinuationID identity.CommandID
	PreAuthID      identity.PreAuthTransactionID
}

type securityKeyStage uint8

const (
	securityKeyRegisterOptions securityKeyStage = iota + 1
	securityKeyRegisterVerify
	securityKeyAssertOptions
	securityKeyAssertVerify
	securityKeyStepUpOptions
	securityKeyStepUpVerify
)

// SecurityKeyCreation participates in exactly one selected MFA registration or
// identified-assertion options command. Copies share serial generation/reveal
// custody. It owns no transaction, journal, verifier or session. The parent must
// defer Discard and retain its own original authority through final precommit.
type SecurityKeyCreation struct{ *securityKeyParticipant }

// SecurityKeyFinalization retains one genuine root-verified MFA protocol
// transition. It can return protocol state only after the actual parent commit;
// it cannot mint a verified result, activate a factor or issue a session itself.
// Copies share serial-use custody and must never be invoked concurrently.
type SecurityKeyFinalization struct{ *securityKeyParticipant }

type securityKeyParticipant struct {
	p      *phase
	digest [32]byte
	input  securityKeyInput
}

//sumtype:decl
type securityKeyInput interface{ securityKeyInput() }

type securityKeyRegistrationOptionsInput struct{ creation webauthn.CeremonyCreation }
type securityKeyRegistrationVerifiedInput struct{ context webauthn.CeremonyContext }
type securityKeyAssertionOptionsInput struct {
	creation webauthn.CeremonyCreation
	scope    SecurityKeyContinuationScope
}
type securityKeyAssertionVerifiedInput struct {
	context    webauthn.CeremonyContext
	scope      SecurityKeyContinuationScope
	owner      kernel.MFACompletionContributor
	completion kernel.MFACompletionPlan
}

func (securityKeyRegistrationOptionsInput) securityKeyInput()  {}
func (securityKeyRegistrationVerifiedInput) securityKeyInput() {}
func (securityKeyAssertionOptionsInput) securityKeyInput()     {}
func (securityKeyAssertionVerifiedInput) securityKeyInput()    {}

func (p *securityKeyParticipant) stage() securityKeyStage {
	if p == nil {
		return 0
	}
	switch p.input.(type) {
	case securityKeyRegistrationOptionsInput:
		return securityKeyRegisterOptions
	case securityKeyRegistrationVerifiedInput:
		return securityKeyRegisterVerify
	case securityKeyAssertionOptionsInput:
		return securityKeyAssertOptions
	case securityKeyAssertionVerifiedInput:
		return securityKeyAssertVerify
	case securityKeyStepUpOptionsInput:
		return securityKeyStepUpOptions
	case securityKeyStepUpVerifiedInput:
		return securityKeyStepUpVerify
	}
	return 0
}

func (p *securityKeyParticipant) continuationScope() SecurityKeyContinuationScope {
	switch input := p.input.(type) {
	case securityKeyRegistrationOptionsInput, securityKeyRegistrationVerifiedInput:
		return SecurityKeyContinuationScope{}
	case securityKeyAssertionOptionsInput:
		return input.scope
	case securityKeyAssertionVerifiedInput:
		return input.scope
	case securityKeyStepUpOptionsInput, securityKeyStepUpVerifiedInput:
		return SecurityKeyContinuationScope{}
	}
	return SecurityKeyContinuationScope{}
}

func (p *securityKeyParticipant) creation() (webauthn.CeremonyCreation, error) {
	switch input := p.input.(type) {
	case securityKeyRegistrationOptionsInput:
		return input.creation, nil
	case securityKeyAssertionOptionsInput:
		return input.creation, nil
	case securityKeyStepUpOptionsInput:
		return input.creation, nil
	case securityKeyRegistrationVerifiedInput, securityKeyAssertionVerifiedInput, securityKeyStepUpVerifiedInput:
		return webauthn.CeremonyCreation{}, webauthn.Invalid{Field: "security_key_creation"}
	}
	return webauthn.CeremonyCreation{}, webauthn.Invalid{Field: "security_key_creation"}
}

func validSecurityKeyScope(s SecurityKeyContinuationScope) bool {
	_, ce := identity.ParseCommandID(string(s.ContinuationID))
	_, pe := identity.ParsePreAuthTransactionID(string(s.PreAuthID))
	return ce == nil && pe == nil && string(s.ContinuationID) != string(s.PreAuthID)
}

func securityKeyDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func securityKeyOperation(stage securityKeyStage) identity.FeatureOperation {
	name := ""
	switch stage {
	case securityKeyRegisterOptions:
		name = "security-key-register-options"
	case securityKeyRegisterVerify:
		name = "security-key-register-verify"
	case securityKeyAssertOptions:
		name = "security-key-assert-options"
	case securityKeyAssertVerify:
		name = "security-key-assert-verify"
	case securityKeyStepUpOptions:
		name = "security-key-step-up-options"
	case securityKeyStepUpVerify:
		name = "security-key-step-up-verify"
	}
	if name == "" {
		return identity.FeatureOperation{}
	}
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa." + name, SchemaID: "mfa-" + name, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if stage == securityKeyAssertOptions || stage == securityKeyAssertVerify {
		op.RecordRequirement = identity.FeatureRecordOmitted
		op.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
	}
	if stage == securityKeyStepUpOptions {
		// Issuing a step-up challenge moves no record; the user is its subject.
		op.RecordRequirement = identity.FeatureRecordOmitted
	}
	return op
}

func securityKeyLifecycle(stage securityKeyStage, l *kernel.LifecyclePlan) bool {
	if l == nil || l.EventIndex != 0 {
		return false
	}
	switch stage {
	case securityKeyRegisterOptions:
		return l.EventType == "factor.enrollment-created.v1" && l.BeforeVersion == 0 && l.AfterVersion == 1
	case securityKeyRegisterVerify:
		return l.EventType == "factor.enrolled.v1" && l.BeforeVersion > 0 && l.BeforeVersion < math.MaxUint64 && l.AfterVersion == l.BeforeVersion+1
	case securityKeyAssertOptions:
		return l.EventType == "mfa.security-key.challenge-created.v1" && l.BeforeVersion == 0 && l.AfterVersion == 0
	case securityKeyAssertVerify:
		return l.EventType == "session.created.v1" && l.BeforeVersion == 0 && l.AfterVersion == 0
	case securityKeyStepUpOptions:
		// Issuing a challenge moves no record, so no version is declared.
		return l.EventType == "mfa.security-key.step-up-challenge-created.v1" && l.BeforeVersion == 0 && l.AfterVersion == 0
	case securityKeyStepUpVerify:
		// Verify advances the WebAuthn credential, the record whose version
		// and counter really move in this Work; Validate binds the exact
		// versions to the assertion.
		return l.EventType == "factor.verified.v1" && l.BeforeVersion > 0 && l.BeforeVersion < math.MaxUint64 && l.AfterVersion == l.BeforeVersion+1
	}
	return false
}

func securityKeyAssertionContext(c webauthn.CeremonyContext) bool {
	return assertionContext(c, true) && string(c.ActorID) != string(c.UserID)
}

// SecurityKeyRegistrationCreation selects non-resident-required enrollment,
// never a primary passkey. Only the public root's opaque creation is accepted.
// The MFA owner must admit recent primary/reauthentication and CSRF itself.
func (s *Store) SecurityKeyRegistrationCreation(input webauthn.CeremonyCreation) (*SecurityKeyCreation, error) {
	i, err := input.Intent()
	if !s.usable() || err != nil || i.Kind != "create" || i.ResidentKeyRequired || len(i.UserHandle) != 32 || !registrationContext(i.Context) || !registrationAlgorithms(i.Algorithms) {
		return nil, webauthn.Invalid{Field: "security_key_creation"}
	}
	digest, err := registrationDigest(i)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyCreation{&securityKeyParticipant{p: &phase{store: s}, input: securityKeyRegistrationOptionsInput{creation: input}, digest: digest}}, nil
}

// SecurityKeyRegistrationFinalization borrows a genuine root verifier output.
// The parent alone binds it to the original pending enrollment/factor/user/RP
// and atomically activates that factor with protocol credential persistence.
func (s *Store) SecurityKeyRegistrationFinalization(input webauthn.RegistrationTransition) (*SecurityKeyFinalization, error) {
	m, err := input.Mutation()
	if !s.usable() || err != nil || m.Ceremony.Intent.Kind != "create" || m.Ceremony.Intent.ResidentKeyRequired || !registrationContext(m.Context) || !registrationAlgorithm(m.Credential.Algorithm, m.Ceremony.Intent.Algorithms) || m.Credential.TenantID != m.Context.TenantID || m.Credential.UserID != m.Context.UserID || m.Credential.Version != 1 {
		return nil, webauthn.Invalid{Field: "security_key_finalization"}
	}
	digest, err := registrationDigest(m)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyFinalization{&securityKeyParticipant{p: &phase{store: s, registration: &m, ceremony: m.Ceremony}, input: securityKeyRegistrationVerifiedInput{context: m.Context}, digest: digest}}, nil
}

// SecurityKeyAssertionCreation selects an identified second-factor allowlist
// under an original MFA continuation, never usernameless or primary signin.
// The parent owns factor mapping and non-consuming child/browser admission.
func (s *Store) SecurityKeyAssertionCreation(input webauthn.CeremonyCreation, scope SecurityKeyContinuationScope) (*SecurityKeyCreation, error) {
	i, err := input.Intent()
	if !s.usable() || err != nil || !validSecurityKeyScope(scope) || !assertionIntent(i, true) || !securityKeyAssertionContext(i.Context) {
		return nil, webauthn.Invalid{Field: "security_key_creation"}
	}
	digest, err := assertionDigest(i)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyCreation{&securityKeyParticipant{p: &phase{store: s, securityKey: true}, input: securityKeyAssertionOptionsInput{creation: input, scope: scope}, digest: digest}}, nil
}

// SecurityKeyAssertionFinalization selects a genuine identified root assertion
// for the exact continuation. The MFA parent must atomically finalize the child,
// shared attempt, factor and session; standalone protocol commitment is forbidden.
func (s *Store) SecurityKeyAssertionFinalization(input webauthn.AssertionTransition, scope SecurityKeyContinuationScope) (*SecurityKeyFinalization, error) {
	m, err := input.Mutation()
	// Security-key MFA never records a clone verdict; its only finalization
	// is the ordinary counter transition.
	if !s.usable() || err != nil || m.Clone || !cloneTransition(m) || !validSecurityKeyScope(scope) || !assertionIntent(m.Ceremony.Intent, true) || !securityKeyAssertionContext(m.Context) || m.Ceremony.Intent.Context.ActorID != m.Context.ActorID || !registrationAlgorithm(m.Before.Algorithm, m.Ceremony.Intent.Algorithms) || m.After.Algorithm != m.Before.Algorithm || m.Before.TenantID != m.Context.TenantID || m.Before.UserID != m.Context.UserID || m.After.TenantID != m.Context.TenantID || m.After.UserID != m.Context.UserID || !bytes.Equal(m.Before.UserHandle, m.Ceremony.Intent.UserHandle) {
		return nil, webauthn.Invalid{Field: "security_key_finalization"}
	}
	digest, err := assertionDigest(m)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyFinalization{&securityKeyParticipant{p: &phase{store: s, assertion: &m, ceremony: m.Ceremony, securityKey: true}, input: securityKeyAssertionVerifiedInput{context: m.Context, scope: scope}, digest: digest}}, nil
}

func validateSecurityKey(c identity.Command, plan kernel.CommandPlan, protocol webauthn.CeremonyContext, digest [32]byte, stage securityKeyStage, scope SecurityKeyContinuationScope, stepUp SecurityKeyStepUpScope) error {
	if stage == securityKeyStepUpOptions || stage == securityKeyStepUpVerify {
		return validateSecurityKeyStepUp(c, plan, protocol, digest, stage, scope, stepUp)
	}
	op := securityKeyOperation(stage)
	s, ok := c.Feature()
	if !ok || op == (identity.FeatureOperation{}) || s.Operation != op || plan.Feature == nil || plan.Feature.Operation != op || plan.Feature.Contributor != securityKeyDescriptor() || !securityKeyLifecycle(stage, plan.Lifecycle) {
		return webauthn.Invalid{Field: "security_key_parent"}
	}
	b := s.Binding
	if b.CommandID != protocol.CommandID || b.TenantID != protocol.TenantID || b.ActorID != protocol.ActorID || b.CorrelationID != protocol.CorrelationID {
		return webauthn.Denied{}
	}
	assertion := stage == securityKeyAssertOptions || stage == securityKeyAssertVerify
	if assertion {
		if !validSecurityKeyScope(scope) || !securityKeyAssertionContext(protocol) || b.UserID != "" || b.AnonymousFlowID != string(scope.PreAuthID) || b.ActorKind != authorization.SubjectServiceAccount || protocol.CommandID == scope.ContinuationID {
			return webauthn.Denied{}
		}
	} else if scope != (SecurityKeyContinuationScope{}) || !registrationContext(protocol) || b.UserID != protocol.UserID || b.ActorKind != authorization.SubjectUser || b.AnonymousFlowID != "" || plan.MFACompletion != nil {
		return webauthn.Denied{}
	}
	if stage == securityKeyAssertVerify {
		m := plan.MFACompletion
		if m == nil || m.ID != scope.ContinuationID || m.UserID != protocol.UserID || m.ScopeDigest == ([32]byte{}) || m.PolicyVersion == 0 || m.FactorVersion == 0 || m.ContinuationVersion == 0 {
			return webauthn.Denied{}
		}
	} else if plan.MFACompletion != nil {
		return webauthn.Denied{}
	}
	fieldName := registrationField
	if assertion {
		fieldName = assertionField
	}
	found := false
	for _, field := range s.Fields {
		if !strings.HasPrefix(field.Name, "webauthn.") {
			continue
		}
		if found || field.Name != fieldName || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, digest[:]) {
			return webauthn.Invalid{Field: "security_key_intent"}
		}
		found = true
	}
	if !found || digest == ([32]byte{}) {
		return webauthn.Invalid{Field: "security_key_intent"}
	}
	return nil
}

func (p *securityKeyParticipant) usable() bool {
	return p != nil && p.p != nil && p.p.store != nil && p.stage() != 0
}

func (p *securityKeyParticipant) protocol() (webauthn.CeremonyContext, error) {
	if !p.usable() {
		return webauthn.CeremonyContext{}, webauthn.Invalid{Field: "security_key_participant"}
	}
	switch input := p.input.(type) {
	case securityKeyRegistrationOptionsInput:
		i, err := input.creation.Intent()
		return i.Context, err
	case securityKeyAssertionOptionsInput:
		i, err := input.creation.Intent()
		return i.Context, err
	case securityKeyRegistrationVerifiedInput:
		return input.context, nil
	case securityKeyAssertionVerifiedInput:
		return input.context, nil
	case securityKeyStepUpOptionsInput:
		i, err := input.creation.Intent()
		return i.Context, err
	case securityKeyStepUpVerifiedInput:
		return input.context, nil
	}
	return webauthn.CeremonyContext{}, webauthn.Invalid{Field: "security_key_participant"}
}

// Fields returns the exact opaque protocol intent digest for the parent's
// canonical command. It grants no factor, continuation or session authority.
func (p *securityKeyParticipant) Fields() ([]identity.FeatureField, error) {
	if !p.usable() {
		return nil, webauthn.Invalid{Field: "security_key_participant"}
	}
	if p.stage() == securityKeyStepUpOptions || p.stage() == securityKeyStepUpVerify {
		return securityKeyStepUpFields(p.digest, p.stepUpScope())
	}
	if p.stage() == securityKeyAssertOptions || p.stage() == securityKeyAssertVerify {
		return assertionFields(p.digest)
	}
	return registrationFields(p.digest)
}

// Validate checks exact MFA operation, parent subject, lifecycle and protocol
// digest without IO. Completion additionally requires the exact original child.
func (p *securityKeyParticipant) Validate(c identity.Command, plan kernel.CommandPlan) error {
	protocol, err := p.protocol()
	if err != nil {
		return err
	}
	if err := validateSecurityKey(c, plan, protocol, p.digest, p.stage(), p.continuationScope(), p.stepUpScope()); err != nil {
		return err
	}
	if p.stage() == securityKeyStepUpVerify {
		m := p.p.assertion
		if m == nil || plan.Lifecycle.BeforeVersion != m.Before.Version || plan.Lifecycle.AfterVersion != m.After.Version {
			return webauthn.Invalid{Field: "security_key_parent"}
		}
	}
	return nil
}

// Generate creates original challenge custody once after acknowledged parent
// reservation, outside SQL. Retry/recovery must never call this method.
func (p *SecurityKeyCreation) Generate(ctx context.Context, now time.Time) error {
	if p == nil || !p.usable() || p.p.participantGenerated || p.p.participantReleased {
		return webauthn.Invalid{Field: "security_key_generation"}
	}
	p.p.participantGenerated = true
	creation, err := p.creation()
	if err != nil {
		return err
	}
	r, ch, err := creation.Generate(ctx, now)
	if err == nil {
		p.p.ceremony, p.p.challenge = r, ch
	}
	return err
}

func (p *securityKeyParticipant) bind(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command, apply bool) error {
	if !p.usable() || ctx == nil || owner == nil {
		return webauthn.Invalid{Field: "security_key_work"}
	}
	if apply {
		if err := w.RequireFeatureCommand(ctx, owner, c); err != nil {
			return err
		}
	}
	b, f, l, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	plan := kernel.CommandPlan{Feature: &f, Lifecycle: &l}
	assertion, assertionVerified := p.input.(securityKeyAssertionVerifiedInput)
	if assertionVerified {
		completionOwner, ok := owner.(kernel.MFACompletionContributor)
		if !ok {
			return webauthn.Denied{}
		}
		if apply {
			_, completion, err := w.MFACompletionConsumption(completionOwner)
			if err != nil {
				return err
			}
			assertion.owner, assertion.completion = completionOwner, completion
		} else if assertion.owner == nil || assertion.owner != completionOwner {
			return webauthn.Denied{}
		}
		// Completion consumption is Apply-only. Final Check retains its exact
		// owned scalar scope, while the live Work still authenticates this owner,
		// command, feature and lifecycle. The snapshot grants no authority.
		plan.MFACompletion = &assertion.completion
	}
	if err := p.Validate(c, plan); err != nil {
		return err
	}
	if !apply {
		if p.p.command != c || p.p.binding != b || p.p.before != l.BeforeVersion || p.p.after != l.AfterVersion {
			return webauthn.Conflict{}
		}
		return nil
	}
	if p.p.command != (identity.Command{}) {
		return webauthn.Conflict{}
	}
	p.p.command, p.p.binding = c, b
	p.p.before, p.p.after = l.BeforeVersion, l.AfterVersion
	if assertionVerified {
		p.input = assertion
	}
	return nil
}

// Apply stages the existing protocol SQL in the exact MFA parent's Work.
// Every error must abort all protocol, factor, continuation and session effects.
func (p *securityKeyParticipant) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if !p.usable() || p.p.participantReleased || p.p.applied || (p.stage() == securityKeyRegisterOptions || p.stage() == securityKeyAssertOptions || p.stage() == securityKeyStepUpOptions) && !p.p.participantGenerated {
		return webauthn.Invalid{Field: "security_key_participant"}
	}
	if err := p.bind(ctx, w, owner, c, true); err != nil {
		return err
	}
	if err := p.p.current(ctx, w); err != nil {
		return err
	}
	var err error
	switch p.stage() {
	case securityKeyRegisterOptions, securityKeyAssertOptions, securityKeyStepUpOptions:
		err = p.p.applyCreation(ctx, w)
	case securityKeyRegisterVerify:
		err = p.p.applyRegistration(ctx, w)
	case securityKeyAssertVerify, securityKeyStepUpVerify:
		err = p.p.applyAssertion(ctx, w)
	}
	if err != nil {
		return err
	}
	if err := p.p.persistEvidenceFor(ctx, w, owner); err != nil {
		return err
	}
	p.p.applied = true
	return p.Check(ctx, w, owner, c)
}

// Check retains exact current-user, protocol credential and absolute expiry
// fences in the parent's final precommit. It cannot renew ceremony authority.
func (p *securityKeyParticipant) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if err := p.bind(ctx, w, owner, c, false); err != nil {
		return err
	}
	if !p.p.applied {
		return webauthn.Denied{}
	}
	if err := p.p.current(ctx, w); err != nil {
		return err
	}
	if err := p.p.checkAssertionCredential(ctx, w); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.p.ceremony.ExpiresAt) || now.Before(p.p.ceremony.ExpiresAt.Add(-5*time.Minute)) {
		return webauthn.Denied{}
	}
	return nil
}

func (p *securityKeyParticipant) result(r identity.CommandResult) error {
	if !p.usable() || p.p.participantReleased {
		return webauthn.Invalid{Field: "security_key_result"}
	}
	p.p.participantReleased = true
	if r.Outcome == identity.CommitOutcomeUnknown || r.Outcome == identity.CommitOutcomeInProgress {
		return webauthn.UnknownCommit{CommandID: r.Binding.CommandID}
	}
	if r.Outcome != identity.CommitOutcomeCommitted || r.Validate() != nil {
		return webauthn.Unavailable{}
	}
	if !p.p.applied {
		return webauthn.Replay{CommandID: r.Binding.CommandID}
	}
	if r.Binding != p.p.binding || r.Feature == nil || r.Feature.Operation != securityKeyOperation(p.stage()) || r.Feature.BeforeVersion != p.p.before || r.Feature.AfterVersion != p.p.after {
		return webauthn.Unavailable{}
	}
	return nil
}

// Result transfers the original challenge only once after acknowledged parent
// commitment. Replay, unknown, failure and cancellation must reveal nothing.
func (p *SecurityKeyCreation) Result(r identity.CommandResult) (webauthn.CeremonyRecord, webauthn.Challenge, error) {
	if p == nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, webauthn.Invalid{Field: "security_key_result"}
	}
	if err := p.result(r); err != nil {
		p.Discard()
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, err
	}
	ch := p.p.challenge
	p.p.challenge = webauthn.Challenge{}
	return p.p.ceremony, ch, nil
}

// Result returns finalized state to the genuine public verifier, never a
// session or a recreated verified result on replay or an unknown outcome.
func (p *SecurityKeyFinalization) Result(r identity.CommandResult) (webauthn.Credential, error) {
	if p == nil {
		return webauthn.Credential{}, webauthn.Invalid{Field: "security_key_result"}
	}
	if err := p.result(r); err != nil {
		return webauthn.Credential{}, err
	}
	if p.stage() == securityKeyRegisterVerify {
		return p.p.registration.Credential, nil
	}
	return p.p.assertion.After, nil
}

// Discard idempotently destroys every unreleased options alias.
func (p *SecurityKeyCreation) Discard() {
	if p != nil && p.securityKeyParticipant != nil && p.p != nil {
		p.p.participantReleased = true
		p.p.challenge.Discard()
		p.p.challenge = webauthn.Challenge{}
	}
}

// Format redacts retained protocol, parent and credential custody.
func (*securityKeyParticipant) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.SecurityKeyParticipant(redacted)"))
}

// MarshalJSON denies implicit protocol/parent export.
func (*securityKeyParticipant) MarshalJSON() ([]byte, error) {
	return nil, webauthn.Invalid{Field: "security_key_participant"}
}
