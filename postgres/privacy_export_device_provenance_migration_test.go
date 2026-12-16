package postgres_test

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

func TestPrivacyDevicePasskeyProvenanceMigrationAllocation(t *testing.T) {
	for _, version := range []migrations.Version{0, 1, 6, migrations.Version(math.MaxInt64) + 1} {
		history, err := (webauthnpg.PrivacyDevicePasskeyProvenanceMigrationSource{Version: version}).Load(context.Background())
		if err == nil || history != nil {
			t.Fatalf("invalid provenance suffix allocation %d returned history", version)
		}
	}
	source := webauthnpg.PrivacyDevicePasskeyProvenanceMigrationSource{Version: 8}
	if history, err := source.Load(nil); err == nil || history != nil { //glippy:ignore-line nil-context -- this test checks that a nil context is rejected.
		t.Fatal("nil context returned history")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled allocation did not preserve cancellation", err)
	}
	first, err := source.Load(context.Background())
	if err != nil || len(first) != 1 {
		t.Fatal("valid provenance suffix allocation", err)
	}
	second, err := source.Load(context.Background())
	if err != nil || len(second) != 1 || first[0].Checksum() != second[0].Checksum() {
		t.Fatal("provenance suffix changed immutable migration", err)
	}
}
