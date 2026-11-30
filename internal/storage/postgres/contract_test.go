package postgres

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/icycodes/protobuf-registry/internal/storage"
	"github.com/icycodes/protobuf-registry/internal/storage/storetest"
)

// testDSNEnv names the environment variable holding a PostgreSQL DSN for the
// integration tests. They are skipped when it is unset.
const testDSNEnv = "PBSR_TEST_POSTGRES_DSN"

// TestMetadataStoreContract runs the shared MetadataStore contract suite
// against PostgreSQL, one freshly migrated schema per test.
func TestMetadataStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storage.MetadataStore {
		return openTestStore(t)
	})
}

// openTestStore opens a Store on a fresh schema from newTestSchemaDSN.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), newTestSchemaDSN(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// newTestSchemaDSN creates a uniquely named empty schema, drops it on cleanup,
// and returns a DSN whose search_path points at it. It skips the test when
// PBSR_TEST_POSTGRES_DSN is unset.
func newTestSchemaDSN(t *testing.T) string {
	t.Helper()
	baseDSN := os.Getenv(testDSNEnv)
	if baseDSN == "" {
		t.Skipf("%s not set", testDSNEnv)
	}
	ctx := context.Background()
	schema := "pbsr_test_" + storage.NewID()

	admin, err := pgx.Connect(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`); err != nil {
			t.Errorf("drop schema %s: %v", schema, err)
		}
	})

	return withSearchPath(t, baseDSN, schema)
}

// withSearchPath adds a search_path runtime parameter to a URL or keyword/value DSN.
func withSearchPath(t *testing.T, dsn, schema string) string {
	t.Helper()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatalf("parse %s: %v", testDSNEnv, err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " search_path=" + schema
}
