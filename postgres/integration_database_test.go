//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// integrationDatabases maps each top-level test name to its database URL, so
// a test and its subtests share one database. The map is guarded by
// integrationDatabasesMu.
var (
	integrationDatabasesMu sync.Mutex
	integrationDatabases   = map[string]string{}
)

// IntegrationDSN returns the URL of an empty database owned by the calling
// top-level test, created on the golib PostgreSQL fixture that
// TEST_DATABASE_URL names. Subtests receive their parent's database. When the
// top-level test ends, the database is dropped WITH (FORCE) and every role
// created since it was made is dropped too, because migrations create
// cluster-wide roles that the next test's migrations create again. Tests
// using it must therefore not run in parallel. A missing, unparsable or
// non-loopback TEST_DATABASE_URL fails the test; there is no fallback.
func IntegrationDSN(t testing.TB) string {
	t.Helper()
	root, _, nested := strings.Cut(t.Name(), "/")
	integrationDatabasesMu.Lock()
	dsn, exists := integrationDatabases[root]
	integrationDatabasesMu.Unlock()
	if exists {
		return dsn
	}
	if nested {
		t.Fatal("call IntegrationDSN in the top-level test before its subtests")
	}
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Fatal("TEST_DATABASE_URL must name a task-owned loopback PostgreSQL fixture")
	}
	config, err := pgx.ParseConfig(base)
	location, parseErr := url.Parse(base)
	if err != nil || parseErr != nil || config.Host != "127.0.0.1" {
		t.Fatal("TEST_DATABASE_URL must be a URL naming a loopback PostgreSQL fixture")
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(root))
	// 5 + 16 + 1 + 16 bytes stays well inside PostgreSQL's 63-byte limit.
	name := "test_" + hex.EncodeToString(digest[:8]) + "_" + hex.EncodeToString(random)
	identifier := pgx.Identifier{name}.Sanitize()
	administer := func(statements func(context.Context, *pgx.Conn) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.ConnectConfig(ctx, config.Copy())
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(context.Background()) }()
		return statements(ctx, conn)
	}
	roles := func(ctx context.Context, conn *pgx.Conn) (map[string]bool, error) {
		rows, err := conn.Query(ctx, "SELECT rolname FROM pg_roles")
		if err != nil {
			return nil, err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		set := make(map[string]bool, len(names))
		for _, name := range names {
			set[name] = true
		}
		return set, err
	}
	var existing map[string]bool
	if err := administer(func(ctx context.Context, conn *pgx.Conn) error {
		var err error
		if existing, err = roles(ctx, conn); err != nil {
			return err
		}
		_, err = conn.Exec(ctx, "CREATE DATABASE "+identifier)
		return err
	}); err != nil {
		t.Fatal("create the test database:", err)
	}
	location.Path = "/" + name
	dsn = location.String()
	integrationDatabasesMu.Lock()
	integrationDatabases[root] = dsn
	integrationDatabasesMu.Unlock()
	t.Cleanup(func() {
		integrationDatabasesMu.Lock()
		delete(integrationDatabases, root)
		integrationDatabasesMu.Unlock()
		if err := administer(func(ctx context.Context, conn *pgx.Conn) error {
			if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+identifier+" WITH (FORCE)"); err != nil {
				return err
			}
			current, err := roles(ctx, conn)
			if err != nil {
				return err
			}
			for role := range current {
				if !existing[role] {
					if _, err := conn.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize()); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			t.Error("drop the test database and its roles:", err)
		}
	})
	return dsn
}
