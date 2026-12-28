package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5"
)

// LoadSecurityKeyCredential selects exact original MFA assertion retry state,
// then delegates current credential reads to the unchanged ordinary Store.
// An MFA Store wrapper must use this method only for its identified assertion
// path; ordinary passkey/standalone callers keep LoadCredential and incur no
// MFA lookup. Matching retained state costs one query; a miss may perform this
// point read plus the ordinary retained/current reads. No result grants factor,
// continuation or session authority. The parent still owns current admission.
func (s *Store) LoadSecurityKeyCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	if ctx == nil || !s.usable() || len(id) == 0 || len(id) > 1024 || !securityKeyAssertionContext(q.Context) {
		return webauthn.Credential{}, webauthn.Invalid{Field: "security_key_lookup"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().Coordinator.MaximumDuration)
	defer cancel()
	if c, found, err := s.loadSecurityKeyAssertionCredential(ctx, q, id); found || err != nil {
		return c, err
	}
	return s.LoadCredential(ctx, q, id)
}

// RecoverSecurityKey participates only in the original MFA parent's genuine
// recovery invocation. Absence proves noncommit; any protocol effect under the
// still-pending parent remains unknown. It never reconstructs protocol evidence,
// factor/session authority or challenge output. The parent reconciles its own
// continuation, capability, factor and session effects through the same owner.
func (s *Store) RecoverSecurityKey(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if !s.usable() || ctx == nil {
		return kernel.RecoveryUnknown, webauthn.Invalid{Field: "security_key_recovery"}
	}
	b, f, l, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	stage := securityKeyStage(0)
	for _, candidate := range []securityKeyStage{securityKeyRegisterOptions, securityKeyRegisterVerify, securityKeyAssertOptions, securityKeyAssertVerify, securityKeyStepUpOptions, securityKeyStepUpVerify} {
		if f.Operation == securityKeyOperation(candidate) {
			stage = candidate
		}
	}
	assertion := stage == securityKeyAssertOptions || stage == securityKeyAssertVerify
	self := !assertion && b.UserID != "" && string(b.ActorID) == string(b.UserID) && b.ActorKind == authorization.SubjectUser && b.AnonymousFlowID == ""
	anonymous := assertion && b.UserID == "" && b.ActorID != "" && b.ActorKind == authorization.SubjectServiceAccount && b.AnonymousFlowID != ""
	if stage == 0 || f.Contributor != securityKeyDescriptor() || !securityKeyLifecycle(stage, &l) || !self && !anonymous {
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

// A retry needs its original pre-transition input so the parent coordinator
// can classify replay. Never rebase that original assertion on today's counter
// or allow a retained snapshot to resurrect a removed cryptographic credential.
func (s *Store) loadSecurityKeyAssertionCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, bool, error) {
	if !securityKeyAssertionContext(q.Context) || q.CeremonyID == "" {
		return webauthn.Credential{}, false, nil
	}
	var before, source []byte
	err := s.pool.Raw().QueryRow(ctx, securityKeyAssertionCredentialSQL, string(q.Context.CommandID), string(q.Context.TenantID), string(q.Context.ActorID), q.CeremonyID, string(q.Context.UserID), q.RPID, id).Scan(&before, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return webauthn.Credential{}, false, nil
	}
	if err != nil {
		return webauthn.Credential{}, false, translate(err)
	}
	var c webauthn.Credential
	var r webauthn.CeremonyRecord
	if len(before) > 32768 || len(source) > 262144 || json.Unmarshal(before, &c) != nil || json.Unmarshal(source, &r) != nil || !assertionIntent(r.Intent, true) || !securityKeyAssertionContext(r.Intent.Context) || r.ID != q.CeremonyID || r.Intent.Context.TenantID != q.Context.TenantID || r.Intent.Context.UserID != q.Context.UserID || r.Intent.Context.ActorID != q.Context.ActorID || r.Intent.RPID != q.RPID || r.Version != 1 || r.ChallengeDigest == ([32]byte{}) || r.ExpiresAt.IsZero() || c.TenantID != q.Context.TenantID || c.UserID != q.Context.UserID || c.RPID != q.RPID || c.Version == 0 || len(c.PublicKey) == 0 || !bytes.Equal(c.ID, id) || !bytes.Equal(c.UserHandle, r.Intent.UserHandle) || !registrationAlgorithm(c.Algorithm, r.Intent.Algorithms) {
		return webauthn.Credential{}, true, webauthn.Denied{}
	}
	return c, true, nil
}

const securityKeyAssertionCredentialSQL = `SELECT e.before_credential,e.ceremony FROM webauthn.effects e
WHERE e.command_id=$1 AND e.tenant_id=$2 AND e.user_id IS NULL AND e.anonymous_flow_id IS NOT NULL
AND e.actor_id=$3 AND e.purpose='identity.mfa.security-key-assert-verify' AND e.ceremony_id=$4
AND e.ceremony->'Intent'->'Context'->>'UserID'=$5 AND e.ceremony->'Intent'->'Context'->>'ActorID'=$3
AND e.before_credential->>'RPID'=$6
AND EXISTS(SELECT 1 FROM webauthn.credentials c WHERE c.rp_id=$6 AND c.credential_id=$7
AND c.tenant_id=$2 AND c.user_id=$5 AND COALESCE(c.record->>'PublicKey','')<>'')`
