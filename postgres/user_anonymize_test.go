package postgres_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

func TestUserAnonymizeMigrationSourceRequiresOrderedPhases(t *testing.T) {
	ok := webauthnpg.UserAnonymizeMigrationSource{CheckpointVersion: 1, CeremonySubjectVersion: 2, CeremonySignupVersion: 3, EffectSubjectVersion: 4, EffectDiscoveredVersion: 5, EffectSignupVersion: 6}
	history, err := ok.Load(context.Background())
	if err != nil || len(history) != 6 || history[0].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("ordered phases", err, len(history))
	}
	for _, step := range history[1:] {
		if step.TransactionMode() != migrations.TransactionModeNone {
			t.Fatal("index phase must build outside a transaction", step.Name())
		}
	}
	for name, bad := range map[string]webauthnpg.UserAnonymizeMigrationSource{
		"zero":      {},
		"unordered": {CheckpointVersion: 1, CeremonySubjectVersion: 3, CeremonySignupVersion: 2, EffectSubjectVersion: 4, EffectDiscoveredVersion: 5, EffectSignupVersion: 6},
		"repeated":  {CheckpointVersion: 1, CeremonySubjectVersion: 1, CeremonySignupVersion: 2, EffectSubjectVersion: 3, EffectDiscoveredVersion: 4, EffectSignupVersion: 5},
	} {
		if _, err := bad.Load(context.Background()); err == nil {
			t.Fatal("accepted invalid migration versions", name)
		}
	}
}

func TestUserAnonymizeContributorRejectsIncompleteConfig(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	valid := webauthnpg.UserAnonymizeConfig{MaximumDuration: time.Second, ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}},
		RetentionPolicyVersion: 1, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	pool, err := database.Connect(context.Background(), database.Config{DSN: "postgres://127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })
	if _, err := webauthnpg.NewUserAnonymizeContributor(pool, valid); err != nil {
		t.Fatal("refused a valid config", err)
	}
	if _, err := webauthnpg.NewUserAnonymizeContributor(nil, valid); err == nil {
		t.Fatal("accepted a nil pool")
	}
	for name, change := range map[string]func(*webauthnpg.UserAnonymizeConfig){
		"duration":    func(c *webauthnpg.UserAnonymizeConfig) { c.MaximumDuration = 6 * time.Second },
		"contract":    func(c *webauthnpg.UserAnonymizeConfig) { c.ConsumerContract = kernel.StatusConsumerContract{} },
		"retention":   func(c *webauthnpg.UserAnonymizeConfig) { c.RetentionPolicyVersion = 0 },
		"current key": func(c *webauthnpg.UserAnonymizeConfig) { c.CurrentKeyVersion = 6 },
		"key version": func(c *webauthnpg.UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
			c.CurrentKeyVersion = 7
		},
	} {
		c := valid
		change(&c)
		if _, err := webauthnpg.NewUserAnonymizeContributor(pool, c); err == nil {
			t.Fatal("accepted invalid config", name)
		}
	}
}
