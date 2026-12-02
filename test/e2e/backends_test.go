//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/blobs3/s3mock"
)

// postgresDSNEnv names the PostgreSQL DSN used by TestPostgresMetadataBackend.
const postgresDSNEnv = "PROTOBAY_TEST_POSTGRES_DSN"

// TestS3BlobBackend runs a protobay server with storage.blobs.backend=s3 against
// the in-memory s3mock and checks the core buf push/dep/export flow, with the
// module files landing in the mock bucket under the configured prefix.
func TestS3BlobBackend(t *testing.T) {
	mock := s3mock.New()
	t.Cleanup(mock.Close)
	const bucket = "protobay-e2e"
	mock.CreateBucket(bucket)

	h := newHarnessWith(t, harnessOptions{env: []string{
		"PROTOBAY_STORAGE_BLOBS_BACKEND=s3",
		"PROTOBAY_STORAGE_BLOBS_S3_BUCKET=" + bucket,
		"PROTOBAY_STORAGE_BLOBS_S3_REGION=us-east-1",
		"PROTOBAY_STORAGE_BLOBS_S3_ENDPOINT=" + mock.URL(),
		"PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE=true",
		"PROTOBAY_STORAGE_BLOBS_S3_PREFIX=registry",
		"PROTOBAY_STORAGE_BLOBS_S3_ACCESS_KEY_ID=e2e-access",
		"PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY=e2e-secret",
	}})
	if mock.Counts().HeadBucket == 0 {
		t.Fatal("readiness did not probe the S3 bucket")
	}

	baseDir, petDir := runCoreFlow(t, h)

	objects := mock.BucketObjects(bucket)
	if len(objects) == 0 {
		t.Fatal("no objects stored in the mock bucket")
	}
	for key := range objects {
		if !strings.HasPrefix(key, "registry/shake256/") {
			t.Fatalf("object key %q lacks the registry/shake256/ prefix", key)
		}
	}
	for _, f := range []struct{ dir, path string }{
		{baseDir, "acme/base/v1/money.proto"},
		{baseDir, "LICENSE"},
		{petDir, "acme/pet/v1/pet.proto"},
	} {
		want := []byte(readFile(t, f.dir, f.path))
		found := false
		for _, data := range objects {
			if bytes.Equal(data, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s is not stored in the mock bucket", f.path)
		}
	}
	if mock.SawChecksumOrChunked() {
		t.Fatal("S3 requests used aws-chunked encoding or checksum trailers")
	}
}

// TestPostgresMetadataBackend runs the core buf flow and the org/token CLI
// against a protobay server using the PostgreSQL metadata store. It skips unless
// PROTOBAY_TEST_POSTGRES_DSN is set; each run uses a fresh schema.
func TestPostgresMetadataBackend(t *testing.T) {
	baseDSN := os.Getenv(postgresDSNEnv)
	if baseDSN == "" {
		t.Skipf("%s not set; run `make postgres-up` and export %s=postgres://protobay:protobay@127.0.0.1:5432/protobay?sslmode=disable", postgresDSNEnv, postgresDSNEnv)
	}
	dsn := newPostgresSchema(t, baseDSN)
	h := newHarnessWith(t, harnessOptions{env: []string{
		"PROTOBAY_STORAGE_METADATA_BACKEND=postgres",
		"PROTOBAY_STORAGE_METADATA_DSN=" + dsn,
	}})

	if out := h.protobay(t, "migrate"); !strings.HasPrefix(out, "migrated postgres ") || strings.Contains(out, "password") {
		t.Fatalf("unexpected migrate output: %q", out)
	}
	runCoreFlow(t, h)

	// Org membership and token lifecycle on Postgres.
	h.protobay(t, "org", "create", "pgorg", "--owner", "acme")
	h.protobay(t, "org", "member", "add", "pgorg", "other")
	other := h.newProfile(t, "pg-other")
	other.login(t, h.otherToken)
	modDir := h.writeModuleDir(t, "pgorg", "pgapi")
	res := other.mustRun(t, modDir, "push", "--create")
	pushedCommitID(t, h, res, "pgorg", "pgapi")

	rows := tsvRows(h.protobay(t, "token", "list", "--user", "other"))
	if len(rows) != 2 {
		t.Fatalf("token list rows = %v, want header + 1", rows)
	}
	h.protobay(t, "token", "revoke", rows[1][0], "--user", "other")
	res = other.mustFail(t, modDir, "push")
	if !strings.Contains(res.stderr, "is invalid") {
		t.Fatalf("push with a revoked token should fail as unauthenticated: %s", res)
	}
}

// runCoreFlow pushes acme/base, resolves and pushes acme/petapis depending on
// it, and checks buf export and a cold-cache buf build of petapis. It returns
// the base and petapis fixture directories.
func runCoreFlow(t *testing.T, h *harness) (baseDir, petDir string) {
	t.Helper()
	acme := h.newProfile(t, "acme")
	acme.login(t, h.acmeToken)

	baseDir = h.copyTestdata(t, "base")
	res := acme.mustRun(t, baseDir, "push", "--create", "--create-visibility", "public")
	baseCommitID := pushedCommitID(t, h, res, "acme", "base")

	petDir = h.copyTestdata(t, "petapis")
	acme.mustRun(t, petDir, "dep", "update")
	if dep := lockDep(t, petDir, h.host+"/acme/base"); dep.Commit != baseCommitID {
		t.Fatalf("buf.lock commit = %s, want %s", dep.Commit, baseCommitID)
	}
	res = acme.mustRun(t, petDir, "push", "--create", "--create-visibility", "public")
	pushedCommitID(t, h, res, "acme", "petapis")

	out := filepath.Join(t.TempDir(), "out")
	acme.mustRun(t, t.TempDir(), "export", h.host+"/acme/petapis", "-o", out)
	got := treeFiles(t, out)
	want := map[string]string{
		"acme/pet/v1/pet.proto":    readFile(t, petDir, "acme/pet/v1/pet.proto"),
		"acme/base/v1/money.proto": readFile(t, baseDir, "acme/base/v1/money.proto"),
	}
	if strings.Join(sortedKeys(got), ",") != strings.Join(sortedKeys(want), ",") {
		t.Fatalf("exported files = %v, want %v", sortedKeys(got), sortedKeys(want))
	}
	for path, content := range want {
		if got[path] != content {
			t.Fatalf("exported %s differs:\n got: %q\nwant: %q", path, got[path], content)
		}
	}

	fresh := h.newProfile(t, "fresh-core")
	fresh.mustRun(t, t.TempDir(), "build", h.host+"/acme/petapis", "-o", filepath.Join(t.TempDir(), "image.binpb"))
	return baseDir, petDir
}

// newPostgresSchema creates an empty schema (dropped on cleanup) and returns
// baseDSN with search_path pointing at it.
func newPostgresSchema(t *testing.T, baseDSN string) string {
	t.Helper()
	ctx := context.Background()
	schema := "protobay_e2e_" + storage.NewID()
	conn, err := pgx.Connect(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect %s: %v", postgresDSNEnv, err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(context.Background(), "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema %s: %v", schema, err)
		}
	})
	if strings.HasPrefix(baseDSN, "postgres://") || strings.HasPrefix(baseDSN, "postgresql://") {
		u, err := url.Parse(baseDSN)
		if err != nil {
			t.Fatalf("parse %s: %v", postgresDSNEnv, err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return baseDSN + " search_path=" + schema
}
