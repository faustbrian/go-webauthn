package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	webauthn "github.com/faustbrian/go-webauthn"
)

// UserAnonymizeMigrationSource adds the webauthn anonymization checkpoint and
// the subject indexes its bounded erasure batches read. Install every phase
// after MigrationSource and the kernel UserAnonymizeCascadeMigrationSource,
// before selecting UserAnonymizeContributor. The checkpoint phase only adds a
// table; each index builds concurrently outside a transaction, so ordinary
// writers keep running. There is no data-loss down migration.
type UserAnonymizeMigrationSource struct {
	CheckpointVersion       migrations.Version
	CeremonySubjectVersion  migrations.Version
	CeremonySignupVersion   migrations.Version
	EffectSubjectVersion    migrations.Version
	EffectDiscoveredVersion migrations.Version
	EffectSignupVersion     migrations.Version
}

// Load returns the ordered phases without I/O. The composition owns the
// permanent version allocations.
func (s UserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	ordered := []migrations.Version{s.CheckpointVersion, s.CeremonySubjectVersion, s.CeremonySignupVersion, s.EffectSubjectVersion, s.EffectDiscoveredVersion, s.EffectSignupVersion}
	if ctx == nil || ordered[0] == 0 || ordered[len(ordered)-1] > migrations.Version(math.MaxInt64) {
		return nil, webauthn.Invalid{Field: "user_anonymize_migrations"}
	}
	for i := 1; i < len(ordered); i++ {
		if ordered[i] <= ordered[i-1] {
			return nil, webauthn.Invalid{Field: "user_anonymize_migrations"}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var result []migrations.Migration
	for _, phase := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.CheckpointVersion, "webauthn_user_anonymize_checkpoint", migrations.TransactionModeDefault, userAnonymizeCheckpointSQL},
		{s.CeremonySubjectVersion, "webauthn_user_anonymize_ceremony_subject_index", migrations.TransactionModeNone, userAnonymizeCeremonySubjectIndexSQL},
		{s.CeremonySignupVersion, "webauthn_user_anonymize_ceremony_signup_index", migrations.TransactionModeNone, userAnonymizeCeremonySignupIndexSQL},
		{s.EffectSubjectVersion, "webauthn_user_anonymize_effect_subject_index", migrations.TransactionModeNone, userAnonymizeEffectSubjectIndexSQL},
		{s.EffectDiscoveredVersion, "webauthn_user_anonymize_effect_discovered_index", migrations.TransactionModeNone, userAnonymizeEffectDiscoveredIndexSQL},
		{s.EffectSignupVersion, "webauthn_user_anonymize_effect_signup_index", migrations.TransactionModeNone, userAnonymizeEffectSignupIndexSQL},
	} {
		migration, err := migrations.NewMigration(phase.version, phase.name, phase.mode, phase.sql, "")
		if err != nil {
			return nil, webauthn.Unavailable{}
		}
		result = append(result, migration)
	}
	return result, nil
}

const userAnonymizeCheckpointSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE webauthn.user_anonymizations (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'webauthn' CHECK(consumer_id='webauthn'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id identity.directory_id NOT NULL,
 privacy_epoch identity.version NOT NULL,
 webauthn_present boolean NOT NULL,
 erased numeric NOT NULL DEFAULT 0 CHECK(erased>=0 AND erased<18446744073709551615 AND scale(erased)=0),
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,user_id,privacy_epoch),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR (NOT webauthn_present AND erased=0)),
 CHECK(webauthn_present OR erased=0)
);
CREATE FUNCTION webauthn.keep_user_anonymization() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'webauthn anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.erased<OLD.erased OR
    (to_jsonb(NEW)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'webauthn anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymization_guard BEFORE UPDATE OR DELETE
 ON webauthn.user_anonymizations FOR EACH ROW
 EXECUTE FUNCTION webauthn.keep_user_anonymization();`

const userAnonymizeCeremonySubjectIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_ceremonies_subject_idx
 ON webauthn.ceremonies(tenant_id,user_id,ceremony_id) WHERE user_id IS NOT NULL`

const userAnonymizeCeremonySignupIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_ceremonies_signup_subject_idx
 ON webauthn.ceremonies(tenant_id,signup_user_id,ceremony_id) WHERE signup_user_id IS NOT NULL`

const userAnonymizeEffectSubjectIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_effects_subject_idx
 ON webauthn.effects(tenant_id,user_id,command_id) WHERE user_id IS NOT NULL`

const userAnonymizeEffectDiscoveredIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_effects_discovered_subject_idx
 ON webauthn.effects(tenant_id,(after_credential->>'UserID'),command_id) WHERE user_id IS NULL`

const userAnonymizeEffectSignupIndexSQL = `CREATE INDEX CONCURRENTLY webauthn_effects_signup_subject_idx
 ON webauthn.effects(tenant_id,(ceremony->'Intent'->'Context'->>'UserID'),command_id) WHERE user_id IS NULL`
