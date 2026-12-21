package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SecurityKeyMigrationSource extends effect attribution for the explicitly
// selected MFA participant. Install after MigrationSource, allocate Version
// permanently above its installed history and all other selected sources, and
// retain it while any original MFA command can be recovered. The default
// WebAuthn/passkey history is unchanged; Load performs no IO or migration.
type SecurityKeyMigrationSource struct{ Version migrations.Version }

// Load returns the single transactional forward constraint extension. Missing
// original storage or a caller-selected version collision must fail at install.
func (s SecurityKeyMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version <= 6 || uint64(s.Version) > math.MaxInt64 {
		return nil, webauthn.Invalid{Field: "security_key_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "webauthn_mfa_security_key", migrations.TransactionModeDefault, securityKeySQL, "")
	if err != nil {
		return nil, webauthn.Unavailable{}
	}
	return []migrations.Migration{m}, nil
}

// Protocol ceremonies remain identified. Only the exact MFA parent's effects
// use its original anonymous browser namespace; no primary-passkey purpose or
// protocol ceremony subject rule is widened.
const securityKeySQL = `ALTER TABLE webauthn.effects DROP CONSTRAINT effects_subject_namespace;
ALTER TABLE webauthn.effects ADD CONSTRAINT effects_subject_namespace CHECK(
 (user_id IS NOT NULL AND anonymous_flow_id IS NULL) OR
 (user_id IS NULL AND anonymous_flow_id IS NOT NULL AND purpose IN ('webauthn.begin-get-discoverable','webauthn.assert-discoverable','identity.passkey.signin-options','identity.passkey.register-options','identity.passkey.register-verify','identity.mfa.security-key-assert-options','identity.mfa.security-key-assert-verify')));
`
