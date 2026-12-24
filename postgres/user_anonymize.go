package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeConsumer is the frozen v1 anonymization consumer ID of this
// store (LIFECYCLE_CONSUMERS.md identity_anonymize row and its webauthn/postgres
// persistence binding).
const userAnonymizeConsumer = "webauthn"

// ErrUserAnonymizeCheckpointAbsent means no completed checkpoint is retained
// for the exact scope; it proves neither absence nor erased data.
var ErrUserAnonymizeCheckpointAbsent = errors.New("webauthn/postgres: anonymization checkpoint absent")

// ErrUserAnonymizeOutcomeUnknown requires Status or an exact retry before the
// attempted batch is treated as committed or rolled back.
var ErrUserAnonymizeOutcomeUnknown = errors.New("webauthn/postgres: anonymization outcome unknown")

// UserAnonymizeState is this consumer's result, not account closure.
type UserAnonymizeState string

const (
	// UserAnonymizeApplied carries the original durable checkpoint.
	UserAnonymizeApplied UserAnonymizeState = "applied"
	// UserAnonymizeNotApplicable proves the target had no WebAuthn rows when
	// erasure was admitted.
	UserAnonymizeNotApplicable UserAnonymizeState = "not-applicable"
	// UserAnonymizePending retains a hold or unfinished erasure batches.
	UserAnonymizePending UserAnonymizeState = "pending"
	// UserAnonymizeOutcomeUnknown never carries an acknowledgement.
	UserAnonymizeOutcomeUnknown UserAnonymizeState = "outcome-unknown"
)

// UserAnonymizeResult exposes evidence only after a known commit. Held is
// meaningful only for pending results.
type UserAnonymizeResult struct {
	State           UserAnonymizeState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format withholds the acknowledgement.
func (UserAnonymizeResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.UserAnonymizeResult(redacted)"))
}

// UserAnonymizeConfig is trusted composition input. The frozen manifest must
// select this exact contract and retention revision. Keep original evidence
// keys while their checkpoints remain readable. MaximumDuration is 1ms..5s.
type UserAnonymizeConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format withholds evidence keys.
func (UserAnonymizeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("webauthnpostgres.UserAnonymizeConfig(redacted)"))
}

// UserAnonymizeContributor erases one anonymization target's WebAuthn state on
// the same primary as the Store. It owns no background work or resources; the
// native identity admission lock serializes each subject.
//
// Erasure follows the W2 set recorded for this consumer: every credential
// record of the user becomes a keyless tombstone that keeps its RP, credential
// ID, tenant, user and user handle, so RP-wide credential-ID and user-handle
// uniqueness survive (goals/passkey-postgres.md); every ceremony of the user,
// including unconsumed signup ceremonies, is deleted; and every effect that
// names the user, including anonymous discoverable effects whose credential
// snapshot does and anonymous signup effects whose ceremony intent does, keeps its command, purpose, fingerprint and ceremony IDs as
// pseudonymous evidence while each retained JSON snapshot becomes an empty
// object (LIFECYCLE_CASCADES.md identity_anonymize row).
type UserAnonymizeContributor struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	tombstone         []byte
	commit            func(context.Context, pgx.Tx) error
}

// NewUserAnonymizeContributor copies the immutable contract and key selection
// without I/O. Install UserAnonymizeMigrationSource after the native WebAuthn
// and kernel anonymization-cascade schemas before enabling it.
func NewUserAnonymizeContributor(pool *database.Pool, config UserAnonymizeConfig) (*UserAnonymizeContributor, error) {
	invalid := webauthn.Invalid{Field: "user_anonymize"}
	if pool == nil || pool.Raw() == nil || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		// A sealed inert sample proves the map key is the key's real version
		// without exposing key material.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeConsumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	tombstone, err := credentialTombstone()
	if err != nil {
		return nil, invalid
	}
	return &UserAnonymizeContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, tombstone: tombstone,
		commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// credentialTombstone is the JSON overlay that clears every key, device and
// counter field of a stored credential. Identity, RP, ID and user handle stay.
func credentialTombstone() ([]byte, error) {
	var zero webauthn.Credential
	return json.Marshal(map[string]any{"PublicKey": zero.PublicKey, "Algorithm": zero.Algorithm, "AAGUID": zero.AAGUID, "Counter": zero.Counter,
		"BackupEligible": false, "BackupState": false, "Extensions": zero.Extensions})
}

// Contribute erases at most limit (1..1024) of the admitted target's WebAuthn
// rows. Every call locks the actual pending native admission and current lawful
// hold. Partial work commits only progress; the final batch and the sole
// webauthn acknowledgement commit in the same transaction. Exact retries
// return the original authenticated evidence. An unknown commit discloses no
// acknowledgement and requires reconciliation.
func (s *UserAnonymizeContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, webauthn.Invalid{Field: "user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, userAnonymizeFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stage(call, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if result.Held {
		return result, nil
	}
	if err := s.commit(call, tx); err != nil || call.Err() != nil {
		return UserAnonymizeResult{State: UserAnonymizeOutcomeUnknown}, ErrUserAnonymizeOutcomeUnknown
	}
	return result, nil
}

func validUserAnonymizeScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeResult{State: UserAnonymizePending, Held: true}, nil
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return completedUserAnonymizeResult(prior), nil
	}
	if !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return zero, err
	}
	progress, err := s.lockProgress(ctx, tx, scope, admission)
	if err != nil {
		return zero, err
	}
	changed, err := s.eraseBatch(ctx, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if changed != 0 {
		tag, err := tx.Exec(ctx, advanceUserAnonymizeSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
			strconv.FormatUint(progress.erased, 10), strconv.FormatInt(changed, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return zero, userAnonymizeFailure(ctx)
		}
		progress.erased += uint64(changed) // #nosec G115 -- eraseBatch bounds changed to 1..limit (at most 1024).
	}
	var remaining bool
	if err := tx.QueryRow(ctx, userAnonymizeRemainingSQL, string(scope.TenantID), string(scope.UserID), s.tombstone).Scan(&remaining); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	if remaining {
		return UserAnonymizeResult{State: UserAnonymizePending}, nil
	}
	if progress.present != (progress.erased != 0) {
		// Admitted rows that vanished without this owner's erasure, or erasure
		// of rows that were absent at admission, are not a proven checkpoint.
		return zero, webauthn.Unavailable{}
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

type userAnonymizeProgress struct {
	erased  uint64
	present bool
}

func (s *UserAnonymizeContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (userAnonymizeProgress, error) {
	var progress userAnonymizeProgress
	var erased string
	err := tx.QueryRow(ctx, lockUserAnonymizeProgressSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&erased, &progress.present)
	if err == nil {
		progress.erased, err = strconv.ParseUint(erased, 10, 64)
		if err != nil || progress.erased == math.MaxUint64 || (!progress.present && progress.erased != 0) {
			return userAnonymizeProgress{}, webauthn.Unavailable{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, userAnonymizeFailure(ctx)
	}
	if err := tx.QueryRow(ctx, userAnonymizeRemainingSQL, string(scope.TenantID), string(scope.UserID), s.tombstone).Scan(&progress.present); err != nil {
		return progress, userAnonymizeFailure(ctx)
	}
	if _, err := tx.Exec(ctx, insertUserAnonymizeProgressSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10), progress.present); err != nil {
		return userAnonymizeProgress{}, userAnonymizeFailure(ctx)
	}
	return progress, nil
}

// eraseBatch erases ceremonies first, then effects, then credentials, each in
// canonical key order, never more than limit rows in total.
func (s *UserAnonymizeContributor) eraseBatch(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (int64, error) {
	var total int64
	for _, step := range []struct {
		sql  string
		args func(remaining int64) []any
	}{
		{eraseUserAnonymizeCeremoniesSQL, func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n} }},
		{eraseUserAnonymizeEffectsSQL, func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n} }},
		{eraseUserAnonymizeCredentialsSQL, func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n, s.tombstone} }},
	} {
		remaining := int64(limit) - total
		if remaining == 0 {
			break
		}
		tag, err := tx.Exec(ctx, step.sql, step.args(remaining)...)
		if err != nil || tag.RowsAffected() < 0 || tag.RowsAffected() > remaining {
			return 0, userAnonymizeFailure(ctx)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

func (s *UserAnonymizeContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress userAnonymizeProgress) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	status := identity.LifecycleAcknowledgementApplied
	if !progress.present {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	checkpoint := progress.erased + 1
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeConsumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, webauthn.Unavailable{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, webauthn.Unavailable{}
	}
	tag, err := tx.Exec(ctx, completeUserAnonymizeSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(status), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	return completedUserAnonymizeResult(ack), nil
}

func completedUserAnonymizeResult(ack identity.LifecycleAcknowledgementV1) UserAnonymizeResult {
	return UserAnonymizeResult{State: UserAnonymizeState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current authority; held or partial work has no usable checkpoint.
func (s *UserAnonymizeContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, webauthn.Invalid{Field: "user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizeWebAuthnCompletion authenticates the retained checkpoint
// for the exact original scope inside the caller's transaction. The trusted
// identity owner must use the same primary, hold the original pending
// admission lock and own the transaction's complete lifetime; this method
// never begins, commits, rolls back or retains it.
// ErrUserAnonymizeCheckpointAbsent proves neither absent nor erased data; here
// it is wrapped in kernel.ErrUserAnonymizeCompletionPending so callers retry.
func (s *UserAnonymizeContributor) ReadUserAnonymizeWebAuthnCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || tx == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, webauthn.Invalid{Field: "user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	ack, err := s.read(call, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}

type userAnonymizeReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeContributor) read(ctx context.Context, reader userAnonymizeReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, contractFingerprint, commandKey []byte
	var commandID, manifest, status, erased, event string
	var keyVersion, contractVersion int64
	var eventSchema uint16
	var occurred time.Time
	var present bool
	err := reader.QueryRow(ctx, readUserAnonymizeCheckpointSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &status, &erased, &present, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &contractFingerprint)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrUserAnonymizeCheckpointAbsent
	}
	if err != nil {
		return zero, webauthn.Unavailable{}
	}
	count, countErr := strconv.ParseUint(erased, 10, 64)
	command, commandErr := identity.ParseCommandID(commandID)
	if countErr != nil || count == math.MaxUint64 || present != (count != 0) || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, webauthn.Unavailable{}
	}
	key, retained := s.keys[uint32(keyVersion)]
	if !retained {
		return zero, webauthn.Unavailable{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, webauthn.Unavailable{}
	}
	want := identity.LifecycleAcknowledgementApplied
	if !present {
		want = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeConsumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != count+1 || r.MutationVersion != count+1 || r.Status != want || status != string(want) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, webauthn.Unavailable{}
	}
	return ack, nil
}

func userAnonymizeFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return webauthn.Unavailable{}
}

// userAnonymizeEffectSubject selects effects naming the user: identified ones;
// anonymous discoverable ones whose credential snapshot names the user; and
// anonymous passkey-first signup ones whose ceremony intent names the
// prospective user that signup later created.
const userAnonymizeEffectSubject = `((e.user_id=$2) OR (e.user_id IS NULL AND (e.after_credential->>'UserID'=$2 OR e.ceremony->'Intent'->'Context'->>'UserID'=$2)))`

// An effect is erased when every retained JSON snapshot is an empty object.
const userAnonymizeEffectLive = `(e.ceremony<>'{}'::jsonb OR COALESCE(e.before_credential,'{}'::jsonb)<>'{}'::jsonb OR COALESCE(e.after_credential,'{}'::jsonb)<>'{}'::jsonb
 OR COALESCE(e.removal_before_credential,'{}'::jsonb)<>'{}'::jsonb OR COALESCE(e.removal_after_credential,'{}'::jsonb)<>'{}'::jsonb
 OR COALESCE(e.enrollment_source,'{}'::jsonb)<>'{}'::jsonb)`

// A credential is erased when applying the tombstone changes nothing but its
// version.
// #nosec G101 -- SQL predicate text over the credential record; it holds no credential.
const userAnonymizeCredentialLive = `((c.record-'Version') IS DISTINCT FROM ((c.record||$4::jsonb)-'Version'))`

const userAnonymizeRemainingSQL = `SELECT EXISTS(SELECT 1 FROM webauthn.ceremonies r WHERE r.tenant_id=$1 AND (r.user_id=$2 OR r.signup_user_id=$2))
 OR EXISTS(SELECT 1 FROM webauthn.effects e WHERE e.tenant_id=$1 AND ` + userAnonymizeEffectSubject + ` AND ` + userAnonymizeEffectLive + `)
 OR EXISTS(SELECT 1 FROM webauthn.credentials c WHERE c.tenant_id=$1 AND c.user_id=$2 AND ` + userAnonymizeCredentialLiveFor3 + `)`

// The remaining query binds the tombstone as $3.
// #nosec G101 -- SQL predicate text over the credential record; it holds no credential.
const userAnonymizeCredentialLiveFor3 = `((c.record-'Version') IS DISTINCT FROM ((c.record||$3::jsonb)-'Version'))`

const eraseUserAnonymizeCeremoniesSQL = `DELETE FROM webauthn.ceremonies WHERE ceremony_id IN (
 SELECT r.ceremony_id FROM webauthn.ceremonies r WHERE r.tenant_id=$1 AND (r.user_id=$2 OR r.signup_user_id=$2)
 ORDER BY r.ceremony_id LIMIT $3 FOR UPDATE)`

const eraseUserAnonymizeEffectsSQL = `UPDATE webauthn.effects SET ceremony='{}'::jsonb,
 before_credential=CASE WHEN before_credential IS NULL THEN NULL ELSE '{}'::jsonb END,
 after_credential=CASE WHEN after_credential IS NULL THEN NULL ELSE '{}'::jsonb END,
 removal_before_credential=CASE WHEN removal_before_credential IS NULL THEN NULL ELSE '{}'::jsonb END,
 removal_after_credential=CASE WHEN removal_after_credential IS NULL THEN NULL ELSE '{}'::jsonb END,
 enrollment_source=CASE WHEN enrollment_source IS NULL THEN NULL ELSE '{}'::jsonb END
 WHERE command_id IN (SELECT e.command_id FROM webauthn.effects e WHERE e.tenant_id=$1 AND ` + userAnonymizeEffectSubject + ` AND ` + userAnonymizeEffectLive + `
 ORDER BY e.command_id LIMIT $3 FOR UPDATE)`

const eraseUserAnonymizeCredentialsSQL = `UPDATE webauthn.credentials SET version=version+1,record=(record||$4::jsonb)||jsonb_build_object('Version',(version+1)::numeric)
 WHERE (rp_id,credential_id) IN (SELECT c.rp_id,c.credential_id FROM webauthn.credentials c WHERE c.tenant_id=$1 AND c.user_id=$2 AND ` + userAnonymizeCredentialLive + `
 ORDER BY c.rp_id,c.credential_id LIMIT $3 FOR UPDATE)`

const lockUserAnonymizeProgressSQL = `SELECT erased::text,webauthn_present FROM webauthn.user_anonymizations
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND user_id=$4 AND command_id=$5 AND manifest_version=$6
 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertUserAnonymizeProgressSQL = `INSERT INTO webauthn.user_anonymizations(tenant_id,user_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,webauthn_present,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,$8,'pending')`

const advanceUserAnonymizeSQL = `UPDATE webauthn.user_anonymizations SET erased=erased+$5::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND erased=$4::text::numeric AND state='pending'`

const completeUserAnonymizeSQL = `UPDATE webauthn.user_anonymizations SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL`

const readUserAnonymizeCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.erased::text,a.webauthn_present,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM webauthn.user_anonymizations a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4 AND c.user_id=a.user_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='webauthn' AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`
