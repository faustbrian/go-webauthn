package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5"
)

// securityKeyStepUpField carries the digest of the step-up scope in the
// parent's command, so a finalization under any other scope is refused.
const securityKeyStepUpField = "webauthn.security-key-step-up.scope"

// SecurityKeyStepUpScope fixes the authenticated session, the protected
// action and the record a security-key step-up ceremony serves. It grants no
// authority: the parent must authenticate the session, its factor, the
// action's policy and the record, and consume the resulting proof itself.
type SecurityKeyStepUpScope struct {
	SessionID      string
	SessionVersion uint64
	Purpose        string
	RecordID       string
}

type securityKeyStepUpOptionsInput struct {
	creation webauthn.CeremonyCreation
	scope    SecurityKeyStepUpScope
}
type securityKeyStepUpVerifiedInput struct {
	context webauthn.CeremonyContext
	scope   SecurityKeyStepUpScope
}

func (securityKeyStepUpOptionsInput) securityKeyInput()  {}
func (securityKeyStepUpVerifiedInput) securityKeyInput() {}

func (p *securityKeyParticipant) stepUpScope() SecurityKeyStepUpScope {
	switch input := p.input.(type) {
	case securityKeyStepUpOptionsInput:
		return input.scope
	case securityKeyStepUpVerifiedInput:
		return input.scope
	case securityKeyRegistrationOptionsInput, securityKeyRegistrationVerifiedInput, securityKeyAssertionOptionsInput, securityKeyAssertionVerifiedInput:
		return SecurityKeyStepUpScope{}
	}
	return SecurityKeyStepUpScope{}
}

func visibleStepUpText(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validSecurityKeyStepUpScope(s SecurityKeyStepUpScope) bool {
	return visibleStepUpText(s.SessionID) && s.SessionVersion != 0 && visibleStepUpText(s.Purpose) && visibleStepUpText(s.RecordID)
}

// securityKeyStepUpDigest is an unambiguous length-prefixed digest of scope.
func securityKeyStepUpDigest(s SecurityKeyStepUpScope) [32]byte {
	frame := []byte("webauthn-security-key-step-up-scope-v1\x00")
	for _, part := range []string{s.SessionID, s.Purpose, s.RecordID} {
		frame = binary.BigEndian.AppendUint64(frame, uint64(len(part)))
		frame = append(frame, part...)
	}
	frame = binary.BigEndian.AppendUint64(frame, s.SessionVersion)
	return sha256.Sum256(frame)
}

func securityKeyStepUpFields(digest [32]byte, scope SecurityKeyStepUpScope) ([]identity.FeatureField, error) {
	fields, err := assertionFields(digest)
	if err != nil || !validSecurityKeyStepUpScope(scope) {
		return nil, webauthn.Invalid{Field: "security_key_step_up"}
	}
	d := securityKeyStepUpDigest(scope)
	return append(fields, identity.FeatureField{Name: securityKeyStepUpField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Clone(d[:])}}), nil
}

// securityKeyStepUpContext is an identified self assertion: the session's
// own user acts, with no anonymous flow.
func securityKeyStepUpContext(c webauthn.CeremonyContext) bool {
	return registrationContext(c)
}

// SecurityKeyStepUpAssertionCreation selects an identified security-key
// assertion for the authenticated user's own step-up under scope, never
// usernameless, primary signin or a login continuation. The parent owns the
// session, factor mapping and action policy.
func (s *Store) SecurityKeyStepUpAssertionCreation(input webauthn.CeremonyCreation, scope SecurityKeyStepUpScope) (*SecurityKeyCreation, error) {
	i, err := input.Intent()
	if !s.usable() || err != nil || !validSecurityKeyStepUpScope(scope) || !assertionIntent(i, false) || !securityKeyStepUpContext(i.Context) {
		return nil, webauthn.Invalid{Field: "security_key_creation"}
	}
	digest, err := assertionDigest(i)
	if err != nil {
		return nil, err
	}
	bound := securityKeyStepUpDigest(scope)
	return &SecurityKeyCreation{&securityKeyParticipant{p: &phase{store: s, securityKey: true, stepUpScope: bound[:]}, input: securityKeyStepUpOptionsInput{creation: input, scope: scope}, digest: digest}}, nil
}

// SecurityKeyStepUpAssertionFinalization selects a genuine identified root
// assertion for the exact step-up scope. Its counter transition is the
// ordinary one login uses; a clone verdict is refused exactly as at login.
// The parent must atomically consume the ceremony and store its proof.
func (s *Store) SecurityKeyStepUpAssertionFinalization(input webauthn.AssertionTransition, scope SecurityKeyStepUpScope) (*SecurityKeyFinalization, error) {
	m, err := input.Mutation()
	if !s.usable() || err != nil || m.Clone || !cloneTransition(m) || !validSecurityKeyStepUpScope(scope) || !assertionIntent(m.Ceremony.Intent, false) || !securityKeyStepUpContext(m.Context) || m.Ceremony.Intent.Context.ActorID != m.Context.ActorID || !registrationAlgorithm(m.Before.Algorithm, m.Ceremony.Intent.Algorithms) || m.After.Algorithm != m.Before.Algorithm || m.Before.TenantID != m.Context.TenantID || m.Before.UserID != m.Context.UserID || m.After.TenantID != m.Context.TenantID || m.After.UserID != m.Context.UserID || !bytes.Equal(m.Before.UserHandle, m.Ceremony.Intent.UserHandle) {
		return nil, webauthn.Invalid{Field: "security_key_finalization"}
	}
	digest, err := assertionDigest(m)
	if err != nil {
		return nil, err
	}
	bound := securityKeyStepUpDigest(scope)
	return &SecurityKeyFinalization{&securityKeyParticipant{p: &phase{store: s, assertion: &m, ceremony: m.Ceremony, securityKey: true, stepUpScope: bound[:]}, input: securityKeyStepUpVerifiedInput{context: m.Context, scope: scope}, digest: digest}}, nil
}

func validateSecurityKeyStepUp(c identity.Command, plan kernel.CommandPlan, protocol webauthn.CeremonyContext, digest [32]byte, stage securityKeyStage, continuation SecurityKeyContinuationScope, scope SecurityKeyStepUpScope) error {
	op := securityKeyOperation(stage)
	s, ok := c.Feature()
	if !ok || op == (identity.FeatureOperation{}) || s.Operation != op || plan.Feature == nil || plan.Feature.Operation != op || plan.Feature.Contributor != securityKeyDescriptor() || !securityKeyLifecycle(stage, plan.Lifecycle) {
		return webauthn.Invalid{Field: "security_key_parent"}
	}
	b := s.Binding
	if b.CommandID != protocol.CommandID || b.TenantID != protocol.TenantID || b.ActorID != protocol.ActorID || b.CorrelationID != protocol.CorrelationID {
		return webauthn.Denied{}
	}
	if continuation != (SecurityKeyContinuationScope{}) || !validSecurityKeyStepUpScope(scope) || !securityKeyStepUpContext(protocol) || b.UserID != protocol.UserID || b.ActorKind != authorization.SubjectUser || b.AnonymousFlowID != "" || plan.MFACompletion != nil {
		return webauthn.Denied{}
	}
	want := securityKeyStepUpDigest(scope)
	intent, bound := false, false
	for _, field := range s.Fields {
		if !bytes.HasPrefix([]byte(field.Name), []byte("webauthn.")) {
			continue
		}
		switch {
		case field.Name == assertionField && !intent && field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, digest[:]):
			intent = true
		case field.Name == securityKeyStepUpField && !bound && field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, want[:]):
			bound = true
		case field.Name == securityKeyStepUpField:
			return webauthn.Denied{}
		default:
			return webauthn.Invalid{Field: "security_key_intent"}
		}
	}
	if !intent || !bound || digest == ([32]byte{}) {
		return webauthn.Invalid{Field: "security_key_intent"}
	}
	return nil
}

// LoadSecurityKeyStepUpCredential refuses a ceremony that options did not
// store under scope, selects exact original step-up retry state, then
// delegates current credential reads to the ordinary Store. A step-up Store
// wrapper uses it only for its identified self assertion path, with the
// scope it will finalize under. The scope refusal is definite and comes
// before any reservation; the consume's digest match stays as the race
// backstop. No result grants factor, session or action authority.
func (s *Store) LoadSecurityKeyStepUpCredential(ctx context.Context, q webauthn.Lookup, id []byte, scope SecurityKeyStepUpScope) (webauthn.Credential, error) {
	if ctx == nil || !s.usable() || len(id) == 0 || len(id) > 1024 || !securityKeyStepUpContext(q.Context) || !validSecurityKeyStepUpScope(scope) {
		return webauthn.Credential{}, webauthn.Invalid{Field: "security_key_lookup"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().Coordinator.MaximumDuration)
	defer cancel()
	if err := s.checkSecurityKeyStepUpScope(ctx, q, scope); err != nil {
		return webauthn.Credential{}, err
	}
	if c, found, err := s.loadSecurityKeyStepUpCredential(ctx, q, id); found || err != nil {
		return c, err
	}
	return s.LoadCredential(ctx, q, id)
}

// A step-up ceremony row carries the digest options stored. Another scope,
// or a row without a digest, is a definite refusal. An absent row is left
// to the ordinary path, which refuses an unknown ceremony itself.
func (s *Store) checkSecurityKeyStepUpScope(ctx context.Context, q webauthn.Lookup, scope SecurityKeyStepUpScope) error {
	if q.CeremonyID == "" {
		return webauthn.Denied{}
	}
	var stored []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT step_up_scope_digest FROM webauthn.ceremonies WHERE ceremony_id=$1 AND tenant_id=$2 AND user_id=$3 AND rp_id=$4`, q.CeremonyID, string(q.Context.TenantID), string(q.Context.UserID), q.RPID).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return translate(err)
	}
	want := securityKeyStepUpDigest(scope)
	if !bytes.Equal(stored, want[:]) {
		return webauthn.Denied{}
	}
	return nil
}

// A retry needs its original pre-transition input; never rebase it on
// today's counter or resurrect a removed credential from retained state.
func (s *Store) loadSecurityKeyStepUpCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, bool, error) {
	if q.CeremonyID == "" {
		return webauthn.Credential{}, false, nil
	}
	var before, source []byte
	err := s.pool.Raw().QueryRow(ctx, securityKeyStepUpCredentialSQL, string(q.Context.CommandID), string(q.Context.TenantID), string(q.Context.UserID), q.CeremonyID, q.RPID, id).Scan(&before, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return webauthn.Credential{}, false, nil
	}
	if err != nil {
		return webauthn.Credential{}, false, translate(err)
	}
	var c webauthn.Credential
	var r webauthn.CeremonyRecord
	if len(before) > 32768 || len(source) > 262144 || json.Unmarshal(before, &c) != nil || json.Unmarshal(source, &r) != nil || !assertionIntent(r.Intent, false) || !securityKeyStepUpContext(r.Intent.Context) || r.ID != q.CeremonyID || r.Intent.Context.TenantID != q.Context.TenantID || r.Intent.Context.UserID != q.Context.UserID || r.Intent.RPID != q.RPID || r.Version != 1 || r.ChallengeDigest == ([32]byte{}) || r.ExpiresAt.IsZero() || c.TenantID != q.Context.TenantID || c.UserID != q.Context.UserID || c.RPID != q.RPID || c.Version == 0 || len(c.PublicKey) == 0 || !bytes.Equal(c.ID, id) || !bytes.Equal(c.UserHandle, r.Intent.UserHandle) || !registrationAlgorithm(c.Algorithm, r.Intent.Algorithms) {
		return webauthn.Credential{}, true, webauthn.Denied{}
	}
	return c, true, nil
}

const securityKeyStepUpCredentialSQL = `SELECT e.before_credential,e.ceremony FROM webauthn.effects e
WHERE e.command_id=$1 AND e.tenant_id=$2 AND e.user_id=$3 AND e.anonymous_flow_id IS NULL
AND e.actor_id=$3 AND e.purpose='identity.mfa.security-key-step-up-verify' AND e.ceremony_id=$4
AND e.ceremony->'Intent'->'Context'->>'UserID'=$3 AND e.before_credential->>'RPID'=$5
AND EXISTS(SELECT 1 FROM webauthn.credentials c WHERE c.rp_id=$5 AND c.credential_id=$6
AND c.tenant_id=$2 AND c.user_id=$3 AND COALESCE(c.record->>'PublicKey','')<>'')`
