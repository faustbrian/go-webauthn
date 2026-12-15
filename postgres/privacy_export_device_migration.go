package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	webauthn "github.com/faustbrian/go-webauthn"
)

// PrivacyDeviceRegistrationMigrationSource supplies an optional, forward-only
// index suffix after this adapter's six original migrations. Version must be a
// free slot greater than six and every other selected predecessor; the composed
// migration runner owns allocation validation. Load performs no I/O.
//
// Install this schema before any standalone-device privacy reader. It does not
// activate a reader, qualify an untracked cohort, or change retained records.
// The partial index includes only the native standalone webauthn.register
// purpose; passkey-owned registration effects remain outside this partition.
//
// Run its single CONCURRENTLY statement outside a transaction on a dedicated
// migration connection with a short session lock_timeout (for example 5s), no
// short statement_timeout, and a bounded caller context. Configure timeouts at
// connection startup: combining SET and concurrent DDL in one SQL execution
// would create a transaction block. The build can wait for older transactions
// and consumes I/O and temporary storage. A failed build can leave an invalid
// index; inspect pg_index.indisvalid and explicitly recover by dropping the
// invalid index concurrently before retrying. IF NOT EXISTS is not proof of a
// completed build. The additive index may remain after a code rollback; this
// source deliberately supplies no down migration.
type PrivacyDeviceRegistrationMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = PrivacyDeviceRegistrationMigrationSource{}

// Load returns one independently allocated nontransactional index migration.
// Invalid allocation, a nil context, or cancellation returns no partial history.
func (s PrivacyDeviceRegistrationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version <= 6 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, webauthn.Invalid{Field: "privacy_device_registration_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "webauthn_standalone_registrations", migrations.TransactionModeNone, privacyDeviceRegistrationIndexSQL, "")
	if err != nil {
		return nil, webauthn.Unavailable{}
	}
	return []migrations.Migration{step}, nil
}

// store.go targetID and FinalizeRegistration bind record_id to the SHA-256
// base64url credential target. It is not unique across RPs, so command_id keeps
// every original registration candidate in a deterministic subject range.
// Tenant/subject equality is the prefix for both exact-empty and bounded dense
// partition reads; purpose is a literal predicate, not a caller-selected owner.
const privacyDeviceRegistrationIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_standalone_registrations ON webauthn.effects(tenant_id,user_id,record_id,command_id) WHERE purpose='webauthn.register';`
