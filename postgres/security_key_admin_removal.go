package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SecurityKeyAdminRemovalRequest names the security-key protocol credential an
// approved administrative MFA reset revokes. Context is the reset command: the
// target user, the distinct administrator actor and the original correlation.
// It is not approval, proof or authority to reset; the MFA parent owns those.
type SecurityKeyAdminRemovalRequest struct {
	Context      webauthn.CeremonyContext
	RPID         string
	CredentialID []byte
}

// Format hides correlated scope and credential identifiers.
func (SecurityKeyAdminRemovalRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.SecurityKeyAdminRemovalRequest(redacted)"))
}

// SecurityKeyAdminRemoval is a serial-use protocol participant in the exact
// administrative MFA reset parent's sole Work. It erases the named security
// key's public verification key under a terminal successor version, so no
// later assertion can verify, and records one protocol effect. It owns no
// transaction, approval, factor or session authority. Every returned error
// must abort the parent's complete Work. Copies share invocation state.
type SecurityKeyAdminRemoval struct{ state *securityKeyAdminRemovalState }
type securityKeyAdminRemovalState struct {
	// self selects the account holder's own removal under factor management
	// instead of an administrative reset; disable, with self, selects the
	// account holder's own MFA disable parent instead.
	self, disable bool
	store         *Store
	request       SecurityKeyAdminRemovalRequest
	command       identity.Command
	binding       identity.CommandBinding
	before, after []byte
	version       uint64
	fingerprint   [32]byte
	applied       bool
}

// SecurityKeyAdminRemoval admits one bounded immutable request without IO. The
// administrator must differ from the target user; there is no anonymous flow.
func (s *Store) SecurityKeyAdminRemoval(input SecurityKeyAdminRemovalRequest) (*SecurityKeyAdminRemoval, error) {
	c := input.Context
	if _, err := identity.ParseCommandID(string(c.CommandID)); !s.usable() || err != nil || c.TenantID == "" || c.UserID == "" || c.ActorID == "" || string(c.ActorID) == string(c.UserID) || c.AnonymousFlowID != "" || c.CorrelationID == "" ||
		input.RPID == "" || len(input.RPID) > 253 || strings.TrimSpace(input.RPID) != input.RPID || len(input.CredentialID) == 0 || len(input.CredentialID) > 1024 {
		return nil, webauthn.Invalid{Field: "security_key_admin_removal"}
	}
	input.CredentialID = bytes.Clone(input.CredentialID)
	return &SecurityKeyAdminRemoval{state: &securityKeyAdminRemovalState{store: s, request: input}}, nil
}

func securityKeyAdminResetOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// securityKeySelfDisableOperation is the account holder's own MFA disable
// over a confirmed security key.
func securityKeySelfDisableOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable", SchemaID: "mfa-security-key-disable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// securityKeySelfRemovalOperation is the account holder's own security-key
// removal under factor management.
func securityKeySelfRemovalOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-security-key-remove", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// parent is the exact parent operation, factor-authority lifecycle event and
// actor rule of a removal: an administrator who is not the target, or the
// target itself.
func (s *securityKeyAdminRemovalState) parent() (identity.FeatureOperation, string) {
	if s.self && s.disable {
		return securityKeySelfDisableOperation(), "factor.removed.v1"
	}
	if s.self {
		return securityKeySelfRemovalOperation(), "factor.removed.v1"
	}
	return securityKeyAdminResetOperation(), "factor.reset.v1"
}

func (s *securityKeyAdminRemovalState) actor(b identity.CommandBinding) bool {
	if s.self {
		return string(b.ActorID) == string(b.UserID)
	}
	return string(b.ActorID) != string(b.UserID)
}

// Validate checks the exact administrative reset operation, MFA contributor,
// factor-reset lifecycle and administrator/target binding without IO.
func (p *SecurityKeyAdminRemoval) Validate(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.state == nil {
		return webauthn.Invalid{Field: "security_key_admin_removal"}
	}
	s, ok := c.Feature()
	l := plan.Lifecycle
	operation, event := p.state.parent()
	if !ok || s.Operation != operation || plan.Feature == nil || plan.Feature.Operation != s.Operation || plan.Feature.Contributor != securityKeyDescriptor() ||
		l == nil || l.EventType != event || l.EventIndex != 0 || l.BeforeVersion == 0 || l.BeforeVersion == math.MaxUint64 || l.AfterVersion != l.BeforeVersion+1 {
		return webauthn.Invalid{Field: "security_key_admin_removal_parent"}
	}
	b, scope := s.Binding, p.state.request.Context
	if b.CommandID != scope.CommandID || b.TenantID != scope.TenantID || b.UserID != scope.UserID || b.ActorID != scope.ActorID || b.ActorKind != authorization.SubjectUser ||
		!p.state.actor(b) || b.AnonymousFlowID != "" || b.RecordID != string(b.UserID) || b.CorrelationID != scope.CorrelationID {
		return webauthn.Denied{}
	}
	return nil
}

func (p *SecurityKeyAdminRemoval) bind(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command, apply bool) error {
	if p == nil || p.state == nil || ctx == nil || owner == nil {
		return webauthn.Invalid{Field: "security_key_admin_removal_work"}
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
	if err = p.Validate(c, kernel.CommandPlan{Feature: &f, Lifecycle: &l}); err != nil {
		return err
	}
	if apply {
		if p.state.command != (identity.Command{}) {
			return webauthn.Conflict{}
		}
		p.state.command, p.state.binding = c, b
	} else if p.state.command != c || p.state.binding != b {
		return webauthn.Conflict{}
	}
	return nil
}

// A security key is identified by its own registration provenance: the MFA
// register-verify effect whose verified credential still matches the current
// record and whose ceremony did not require a resident key. A primary passkey
// never carries that effect, so it can never be erased under an MFA reset.
const securityKeyAdminRemovalLockSQL = `SELECT c.record,c.version::text FROM webauthn.credentials c
WHERE c.rp_id=$1 AND c.credential_id=$2 AND c.tenant_id=$3 AND c.user_id=$4 AND COALESCE(c.record->>'PublicKey','')<>''
AND EXISTS(SELECT 1 FROM webauthn.effects e WHERE e.tenant_id=c.tenant_id AND e.user_id=c.user_id AND e.anonymous_flow_id IS NULL
 AND e.purpose='identity.mfa.security-key-register-verify' AND e.before_credential IS NULL AND e.after_credential->>'ID'=$5
 AND e.after_credential->>'RPID'=c.rp_id AND e.after_credential->'PublicKey'=c.record->'PublicKey' AND e.after_credential->'Algorithm'=c.record->'Algorithm'
 AND e.ceremony->'Intent'->>'Kind'='create' AND COALESCE(e.ceremony->'Intent'->>'ResidentKeyRequired','false')='false')
FOR UPDATE OF c`

// Apply locks the target user's exact live credential and replaces its record
// with a terminal successor without a public key; RP-wide credential and handle
// reservations remain so the key cannot be re-registered as the same identity.
// An absent or already revoked credential denies rather than reporting success.
func (p *SecurityKeyAdminRemoval) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if p == nil || p.state == nil || p.state.applied {
		return webauthn.Invalid{Field: "security_key_admin_removal"}
	}
	if err := p.bind(ctx, w, owner, c, true); err != nil {
		return err
	}
	s, r := p.state, p.state.request
	rows, err := w.Query(ctx, securityKeyAdminRemovalLockSQL, r.RPID, r.CredentialID, string(r.Context.TenantID), string(r.Context.UserID), base64.StdEncoding.EncodeToString(r.CredentialID))
	if err != nil {
		return err
	}
	if !rows.Next() {
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		return webauthn.Denied{}
	}
	var version string
	err = rows.Scan(&s.before, &version)
	if rows.Next() {
		err = webauthn.Unavailable{}
	}
	rowErr := rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if rowErr != nil {
		return rowErr
	}
	var before webauthn.Credential
	if len(s.before) > 32768 || json.Unmarshal(s.before, &before) != nil || before.TenantID != r.Context.TenantID || before.UserID != r.Context.UserID || before.RPID != r.RPID ||
		!bytes.Equal(before.ID, r.CredentialID) || len(before.PublicKey) == 0 || before.Version == 0 || before.Version >= math.MaxUint64-1 || version != strconv.FormatUint(before.Version, 10) {
		return webauthn.Denied{}
	}
	after := before
	after.PublicKey = nil
	after.Version++
	if s.after, err = json.Marshal(after); err != nil {
		return webauthn.Unavailable{}
	}
	s.version = after.Version
	n, err := w.Exec(ctx, `UPDATE webauthn.credentials SET version=$1::numeric,record=$2::jsonb WHERE rp_id=$3 AND credential_id=$4 AND tenant_id=$5 AND user_id=$6 AND version=$7::numeric AND record=$8::jsonb`,
		strconv.FormatUint(after.Version, 10), string(s.after), r.RPID, r.CredentialID, string(r.Context.TenantID), string(r.Context.UserID), version, string(s.before))
	if err != nil {
		return err
	}
	if n != 1 {
		return webauthn.Conflict{}
	}
	b, fp, _, err := w.FeatureCommandIdentity(owner)
	if err != nil || b != s.binding {
		return webauthn.Invalid{Field: "security_key_admin_removal_custody"}
	}
	s.fingerprint = fp
	n, err = w.Exec(ctx, `INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,before_credential,after_credential) VALUES($1,$2,$3,$4,$5,$6,$7,'','null'::jsonb,$8::jsonb,$9::jsonb) ON CONFLICT DO NOTHING`,
		string(b.CommandID), string(b.TenantID), string(b.UserID), string(b.ActorID), b.OperationID, b.RecordID, fp[:], string(s.before), string(s.after))
	if err != nil {
		return err
	}
	if n != 1 {
		return webauthn.Conflict{}
	}
	s.applied = true
	return p.Check(ctx, w, owner, c)
}

// Check repeats the exact terminal successor and its effect in the parent's
// final precommit, so another staged write cannot restore the erased key.
func (p *SecurityKeyAdminRemoval) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if err := p.bind(ctx, w, owner, c, false); err != nil {
		return err
	}
	s, r := p.state, p.state.request
	if !s.applied {
		return webauthn.Denied{}
	}
	rows, err := w.Query(ctx, `SELECT 1 FROM webauthn.credentials c WHERE c.rp_id=$1 AND c.credential_id=$2 AND c.tenant_id=$3 AND c.user_id=$4 AND c.version=$5::numeric AND c.record=$6::jsonb
AND EXISTS(SELECT 1 FROM webauthn.effects e WHERE e.command_id=$7 AND e.tenant_id=$3 AND e.user_id=$4 AND e.actor_id=$8 AND e.purpose=$9 AND e.record_id=$10 AND e.fingerprint=$11 AND e.ceremony_id='' AND e.ceremony='null'::jsonb AND e.before_credential=$12::jsonb AND e.after_credential=$6::jsonb AND e.anonymous_flow_id IS NULL)
AND EXISTS(SELECT 1 FROM webauthn.effects g WHERE g.tenant_id=$3 AND g.user_id=$4 AND g.anonymous_flow_id IS NULL AND g.purpose='identity.mfa.security-key-register-verify' AND g.before_credential IS NULL AND g.after_credential->>'ID'=$13
 AND g.after_credential->>'RPID'=$1 AND g.after_credential->'PublicKey'=$12::jsonb->'PublicKey' AND g.after_credential->'Algorithm'=$12::jsonb->'Algorithm' AND g.ceremony->'Intent'->>'Kind'='create' AND COALESCE(g.ceremony->'Intent'->>'ResidentKeyRequired','false')='false')`,
		r.RPID, r.CredentialID, string(r.Context.TenantID), string(r.Context.UserID), strconv.FormatUint(s.version, 10), string(s.after), string(s.binding.CommandID), string(s.binding.ActorID), s.binding.OperationID, s.binding.RecordID, s.fingerprint[:], string(s.before), base64.StdEncoding.EncodeToString(r.CredentialID))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return err
		}
		return webauthn.Denied{}
	}
	return rows.Err()
}

// Recover reports only the original command's retained protocol effect: none
// proves this command did not remove; one beside a pending journal is Unknown.
func (p *SecurityKeyAdminRemoval) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if p == nil || p.state == nil || !p.state.store.usable() || ctx == nil {
		return kernel.RecoveryUnknown, webauthn.Invalid{Field: "security_key_admin_removal_recovery"}
	}
	b, f, l, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	operation, event := p.state.parent()
	if f.Contributor != securityKeyDescriptor() || f.Operation != operation || b.ActorKind != authorization.SubjectUser || !p.state.actor(b) || b.AnonymousFlowID != "" || l.EventType != event || l.BeforeVersion == 0 || l.BeforeVersion == math.MaxUint64 || l.AfterVersion != l.BeforeVersion+1 {
		return kernel.RecoveryUnknown, webauthn.Denied{}
	}
	rows, err := w.Query(ctx, `SELECT 1 FROM webauthn.effects WHERE command_id=$1`, string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if rows.Next() {
		return kernel.RecoveryUnknown, nil
	}
	if err = rows.Err(); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryNotCommitted, nil
}

// Format hides original input and invocation state.
func (SecurityKeyAdminRemoval) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.SecurityKeyAdminRemoval(redacted)"))
}

// MarshalJSON prevents accidental export of provisional invocation state.
func (SecurityKeyAdminRemoval) MarshalJSON() ([]byte, error) {
	return nil, webauthn.Invalid{Field: "security_key_admin_removal"}
}

// SecurityKeySelfRemovalRequest names the account holder's own security-key
// protocol credential that its factor management removes. Context is the
// removal command, whose actor is the user itself. It is not proof or
// authority to remove; the MFA parent owns those.
type SecurityKeySelfRemovalRequest struct {
	Context      webauthn.CeremonyContext
	RPID         string
	CredentialID []byte
}

// Format hides correlated scope and credential identifiers.
func (SecurityKeySelfRemovalRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.SecurityKeySelfRemovalRequest(redacted)"))
}

// MarshalJSON prevents accidental export of the credential identity.
func (SecurityKeySelfRemovalRequest) MarshalJSON() ([]byte, error) {
	return nil, webauthn.Invalid{Field: "security_key_self_removal"}
}

// MarshalText prevents accidental text export of the credential identity.
func (SecurityKeySelfRemovalRequest) MarshalText() ([]byte, error) {
	return nil, webauthn.Invalid{Field: "security_key_self_removal"}
}

// SecurityKeySelfRemoval is the account holder's own removal: the same
// serial-use participant as SecurityKeyAdminRemoval, with the same terminal
// successor and protocol effect, in the exact identity.mfa.factor-update
// security-key removal parent whose actor is the user and whose
// factor-authority lifecycle is factor.removed.v1; SecurityKeySelfDisable
// selects the identity.mfa.disable security-key parent instead. Every
// returned error must abort the parent's complete Work. Copies share
// invocation state.
type SecurityKeySelfRemoval struct{ removal SecurityKeyAdminRemoval }

// SecurityKeySelfRemoval admits one bounded immutable request without IO. The
// actor must be the target user; there is no anonymous flow.
func (s *Store) SecurityKeySelfRemoval(input SecurityKeySelfRemovalRequest) (*SecurityKeySelfRemoval, error) {
	return s.securityKeySelfRemoval(input, false)
}

// SecurityKeySelfDisable is SecurityKeySelfRemoval in the exact
// identity.mfa.disable security-key parent instead of factor management,
// with the same actor rule, lifecycle, terminal successor and effect.
func (s *Store) SecurityKeySelfDisable(input SecurityKeySelfRemovalRequest) (*SecurityKeySelfRemoval, error) {
	return s.securityKeySelfRemoval(input, true)
}

func (s *Store) securityKeySelfRemoval(input SecurityKeySelfRemovalRequest, disable bool) (*SecurityKeySelfRemoval, error) {
	c := input.Context
	if _, err := identity.ParseCommandID(string(c.CommandID)); !s.usable() || err != nil || c.TenantID == "" || c.UserID == "" || string(c.ActorID) != string(c.UserID) || c.AnonymousFlowID != "" || c.CorrelationID == "" ||
		input.RPID == "" || len(input.RPID) > 253 || strings.TrimSpace(input.RPID) != input.RPID || len(input.CredentialID) == 0 || len(input.CredentialID) > 1024 {
		return nil, webauthn.Invalid{Field: "security_key_self_removal"}
	}
	request := SecurityKeyAdminRemovalRequest{Context: c, RPID: input.RPID, CredentialID: bytes.Clone(input.CredentialID)}
	return &SecurityKeySelfRemoval{removal: SecurityKeyAdminRemoval{state: &securityKeyAdminRemovalState{self: true, disable: disable, store: s, request: request}}}, nil
}

// Validate checks the exact self-removal parent without IO.
func (p *SecurityKeySelfRemoval) Validate(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil {
		return webauthn.Invalid{Field: "security_key_self_removal"}
	}
	return p.removal.Validate(c, plan)
}

// Apply locks the user's exact live credential and replaces its record with
// a terminal successor without a public key, as SecurityKeyAdminRemoval does.
func (p *SecurityKeySelfRemoval) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if p == nil {
		return webauthn.Invalid{Field: "security_key_self_removal"}
	}
	return p.removal.Apply(ctx, w, owner, c)
}

// Check repeats the terminal successor and its effect in the final precommit.
func (p *SecurityKeySelfRemoval) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if p == nil {
		return webauthn.Invalid{Field: "security_key_self_removal"}
	}
	return p.removal.Check(ctx, w, owner, c)
}

// Recover reports only the original command's retained protocol effect.
func (p *SecurityKeySelfRemoval) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if p == nil {
		return kernel.RecoveryUnknown, webauthn.Invalid{Field: "security_key_self_removal_recovery"}
	}
	return p.removal.Recover(ctx, w, owner)
}

// Format hides original input and invocation state.
func (SecurityKeySelfRemoval) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.SecurityKeySelfRemoval(redacted)"))
}

// MarshalJSON prevents accidental export of provisional invocation state.
func (SecurityKeySelfRemoval) MarshalJSON() ([]byte, error) {
	return nil, webauthn.Invalid{Field: "security_key_self_removal"}
}

// MarshalText prevents accidental text export of provisional invocation state.
func (SecurityKeySelfRemoval) MarshalText() ([]byte, error) {
	return nil, webauthn.Invalid{Field: "security_key_self_removal"}
}
