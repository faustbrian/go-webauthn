package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	webauthn "github.com/faustbrian/go-webauthn"
)

// PrivacyDevicePasskeyProvenanceMigrationSource supplies an optional native
// registration-provenance index after the adapter's six original migrations.
// Version must be a free slot after every selected predecessor; the composed
// runner owns allocation validation, including other optional index sources.
// It neither activates a privacy reader nor selects a passkey application.
// Load performs no I/O and owns no connection or background process.
//
// Install this suffix before a reader needs bounded passkey-origin discovery.
// The native verified Credential.UserID snapshot covers identified enrollment
// and anonymous signup, whose parent effect user_id deliberately remains NULL.
// The index does not establish provenance by itself: readers must still verify
// tenant, parent scope, committed receipt and the exact native RP/credential.
//
// Run the single CONCURRENTLY statement outside a transaction on a dedicated
// connection with a short session lock_timeout (for example 5s), no short
// statement_timeout, and a bounded context. Configure timeouts at connection
// startup; combining SET and concurrent DDL in one execution creates an implicit
// transaction block. Concurrent builds can wait for older transactions and use
// build I/O/storage. A failure can leave an invalid index: inspect
// pg_index.indisvalid, drop an invalid index concurrently and explicitly recover
// before retrying. IF NOT EXISTS is not completion proof. This additive index
// can remain after a code rollback; no down migration or backfill is supplied.
type PrivacyDevicePasskeyProvenanceMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = PrivacyDevicePasskeyProvenanceMigrationSource{}

// Load returns one separately allocated nontransactional forward-only index.
// Invalid allocation, a nil context or cancellation returns no partial history.
func (s PrivacyDevicePasskeyProvenanceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version <= 6 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, webauthn.Invalid{Field: "privacy_device_passkey_provenance_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "webauthn_passkey_registration_subjects", migrations.TransactionModeNone, privacyDevicePasskeyProvenanceIndexSQL, "")
	if err != nil {
		return nil, webauthn.Unavailable{}
	}
	return []migrations.Migration{step}, nil
}

// RegistrationFinalization.Apply and SessionRegistrationFinalization.Apply
// persist the verifier-issued Credential through phase.persistEvidenceFor under
// this exact parent purpose. SignupRegistrationFinalization keeps the anonymous parent
// binding, so indexing effect.user_id would omit its real created subject.
// C collation matches identity.directory_id's case-sensitive scope; command_id
// preserves every original registration in a bounded deterministic subject range.
// #nosec G101 -- SQL index text that names credential columns; it holds no credential.
const privacyDevicePasskeyProvenanceIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_passkey_registration_subjects ON webauthn.effects(tenant_id,((after_credential->>'UserID') COLLATE "C"),command_id) WHERE purpose='identity.passkey.register-verify';`
