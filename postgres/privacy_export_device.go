package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// DevicePrivacyExportConfig bounds native complete-subject metadata reads.
// MaximumDuration must be positive and no greater than one minute.
type DevicePrivacyExportConfig struct{ MaximumDuration time.Duration }

// DevicePrivacyExportContributor stages only standalone WebAuthn device IDs
// and registration times under the original subject-locked lifecycle cut.
// Both optional registration indexes must already be installed. Every native
// registration, assertion and removal writer in the selected cohort must use
// lifecycle tracking; this owner cannot qualify earlier untracked history.
// It owns no connection, goroutine, admission, worker or download authority.
// Immutable instances may serve concurrent calls with separate serial Work.
type DevicePrivacyExportContributor struct{ maximumDuration time.Duration }

var _ kernel.PrivacyExportStagedContributor = (*DevicePrivacyExportContributor)(nil)

// NewDevicePrivacyExportContributor selects the fixed native WebAuthn V1 owner.
// No I/O occurs. Current protocol rows must have exactly one retained committed
// standalone or passkey origin. Known passkey devices are excluded, not copied;
// missing or contradictory origin fails the complete projection, never absence.
func NewDevicePrivacyExportContributor(c DevicePrivacyExportConfig) (*DevicePrivacyExportContributor, error) {
	if c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return nil, identity.InvalidInputError{Field: "webauthn_privacy_export"}
	}
	return &DevicePrivacyExportContributor{maximumDuration: c.MaximumDuration}, nil
}

// Descriptor identifies only webauthn/privacy-cut-v1; zero and nil owners deny.
func (p *DevicePrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	if p == nil || p.maximumDuration <= 0 || p.maximumDuration > time.Minute {
		return kernel.ContributorDescriptor{}
	}
	return kernel.ContributorDescriptor{Owner: "webauthn", ContractID: "webauthn/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads the real positive subject frontier using the
// original tracking-enabled Work, not a version, timestamp or synthetic cut.
func (p *DevicePrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p.Descriptor().Owner == "" || ctx == nil {
		return 0, identity.InvalidInputError{Field: "webauthn_privacy_export"}
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	return w.ReadTrackedLifecyclePosition(bounded, p)
}

// CapturePrivacyExportFragment verifies all bounded current/origin partitions
// before staging canonical id,kind,created_at rows. Raw credential IDs, command
// IDs, keys, handles, counters and complete records never leave SQL. RP scope
// is used only by the internal framed ID and is never staged.
// Exact empty and proven passkey-only partitions are NotApplicable; unproved
// current rows, orphan effects, ambiguity, overflow or changed cuts fail closed.
func (p *DevicePrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	var zero kernel.PrivacyExportFragmentCapture
	if p.Descriptor().Owner == "" || ctx == nil {
		return zero, identity.InvalidInputError{Field: "webauthn_privacy_export"}
	}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != "webauthn" || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.ContractMajor != 1 || binding.ContractMinor != 0 {
		return zero, identity.InvalidInputError{Field: "webauthn_privacy_export"}
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	position, err := w.ReadTrackedLifecyclePosition(bounded, p)
	if err != nil {
		return zero, err
	}
	query := func(sql string) (*kernel.WorkRows, error) {
		return w.Query(bounded, p, sql, string(tenant), string(subject), int32(privacyDeviceMaximumRows+1))
	}
	currentRows, err := query(privacyDeviceCurrentSQL)
	if err != nil {
		return zero, err
	}
	current, err := readPrivacyDeviceCurrent(currentRows)
	if err != nil {
		return zero, err
	}
	standaloneRows, err := query(privacyDeviceStandaloneSQL)
	if err != nil {
		return zero, err
	}
	standalone, err := readPrivacyDeviceOrigins(standaloneRows)
	if err != nil {
		return zero, err
	}
	passkeyRows, err := query(privacyDevicePasskeySQL)
	if err != nil {
		return zero, err
	}
	passkey, err := readPrivacyDeviceOrigins(passkeyRows)
	if err != nil {
		return zero, err
	}
	data, err := encodePrivacyDeviceExportRows(current, standalone, passkey)
	if err != nil {
		return zero, err
	}
	defer clear(data)
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(data) == 0 {
		return result, nil
	}
	if err := w.Stage(bounded, p, data); err != nil {
		return zero, err
	}
	result.Classification = identity.PrivacyExportFragmentData
	return result, nil
}
