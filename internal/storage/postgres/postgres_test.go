package postgres

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/TabbyML/protobay/internal/storage"
)

func TestMapWriteErr(t *testing.T) {
	plain := errors.New("plain")
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"unique violation", &pgconn.PgError{Code: "23505"}, storage.ErrAlreadyExists},
		{"foreign key violation", &pgconn.PgError{Code: "23503"}, storage.ErrNotFound},
		{"wrapped unique violation", fmt.Errorf("ctx: %w", &pgconn.PgError{Code: "23505"}), storage.ErrAlreadyExists},
		{"check violation", &pgconn.PgError{Code: "23514"}, nil},
		{"non-pg error", plain, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mapWriteErr(tc.err)
			if tc.want == nil {
				for _, sentinel := range []error{storage.ErrAlreadyExists, storage.ErrNotFound, storage.ErrInUse} {
					if errors.Is(got, sentinel) {
						t.Fatalf("mapWriteErr(%v) = %v, unexpectedly a sentinel", tc.err, got)
					}
				}
				if !errors.Is(got, tc.err) {
					t.Fatalf("mapWriteErr(%v) = %v, want the original error", tc.err, got)
				}
				return
			}
			if !errors.Is(got, tc.want) {
				t.Fatalf("mapWriteErr(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestMapDeleteErr(t *testing.T) {
	if got := mapDeleteErr(&pgconn.PgError{Code: "23503"}); !errors.Is(got, storage.ErrInUse) {
		t.Fatalf("mapDeleteErr(23503) = %v, want ErrInUse", got)
	}
	if got := mapDeleteErr(&pgconn.PgError{Code: "23505"}); errors.Is(got, storage.ErrInUse) {
		t.Fatalf("mapDeleteErr(23505) = %v, want not ErrInUse", got)
	}
}

func TestMapReadErr(t *testing.T) {
	if got := mapReadErr(pgx.ErrNoRows); !errors.Is(got, storage.ErrNotFound) {
		t.Fatalf("mapReadErr(ErrNoRows) = %v, want ErrNotFound", got)
	}
	if got := mapReadErr(fmt.Errorf("scan: %w", pgx.ErrNoRows)); !errors.Is(got, storage.ErrNotFound) {
		t.Fatalf("mapReadErr(wrapped ErrNoRows) = %v, want ErrNotFound", got)
	}
	plain := errors.New("plain")
	if got := mapReadErr(plain); got != plain {
		t.Fatalf("mapReadErr(plain) = %v, want unchanged", got)
	}
}

func TestSQLState(t *testing.T) {
	if got := sqlState(fmt.Errorf("x: %w", &pgconn.PgError{Code: "23505"})); got != "23505" {
		t.Fatalf("sqlState = %q, want 23505", got)
	}
	if got := sqlState(errors.New("plain")); got != "" {
		t.Fatalf("sqlState(plain) = %q, want empty", got)
	}
}

// TestMigrationsEmbedded checks the embedded migration set without a database:
// contiguous versions starting at 1, the expected files, and no SQLite-only syntax.
func TestMigrationsEmbedded(t *testing.T) {
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{"0001_init.sql", "0002_org_members.sql", "0003_device_auth.sql", "0004_external_identities.sql", "0005_commit_file_size.sql", "0006_external_commits.sql", "0007_external_commit_ids.sql", "0008_token_scopes.sql", "0009_org_viewer_role.sql", "0010_webhooks.sql", "0011_sessions.sql"}
	if len(ms) != len(wantNames) {
		t.Fatalf("got %d migrations, want %d", len(ms), len(wantNames))
	}
	sqliteOnly := regexp.MustCompile(`(?i)\b(AUTOINCREMENT|PRAGMA|NOCASE|STRICT|WITHOUT\s+ROWID|BLOB)\b`)
	for i, m := range ms {
		if m.version != i+1 || m.name != wantNames[i] {
			t.Fatalf("migration %d = %+v, want version %d %s", i, m, i+1, wantNames[i])
		}
		raw, err := fs.ReadFile(migrationFS, "migrations/"+m.name)
		if err != nil {
			t.Fatal(err)
		}
		script := stripSQLComments(string(raw))
		if strings.TrimSpace(script) == "" {
			t.Fatalf("%s is empty", m.name)
		}
		if !strings.HasSuffix(strings.TrimSpace(script), ";") {
			t.Fatalf("%s does not end with ';'", m.name)
		}
		if strings.Count(script, "(") != strings.Count(script, ")") {
			t.Fatalf("%s has unbalanced parentheses", m.name)
		}
		if loc := sqliteOnly.FindString(script); loc != "" {
			t.Fatalf("%s contains SQLite-only syntax %q", m.name, loc)
		}
		// Migrations run inside a transaction; they must not manage their own.
		if regexp.MustCompile(`(?i)\b(BEGIN|COMMIT|ROLLBACK)\s*;`).MatchString(script) {
			t.Fatalf("%s contains transaction control statements", m.name)
		}
	}
}

func stripSQLComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// TestOpenIsIdempotent re-opens a migrated schema (integration; needs PROTOBAY_TEST_POSTGRES_DSN).
func TestOpenIsIdempotent(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	var applied int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	if applied != len(ms) {
		t.Fatalf("schema_migrations has %d rows, want %d", applied, len(ms))
	}
	again, err := Open(ctx, s.pool.Config().ConnString())
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer again.Close()
	if err := again.pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != len(ms) {
		t.Fatalf("after re-Open schema_migrations has %d rows, want %d", applied, len(ms))
	}
}

// TestConcurrentOpen migrates one empty schema from two goroutines at once;
// the migrate advisory lock must serialize them (integration; needs PROTOBAY_TEST_POSTGRES_DSN).
func TestConcurrentOpen(t *testing.T) {
	dsn := newTestSchemaDSN(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	stores := make([]*Store, 2)
	errs := make([]error, 2)
	for i := range stores {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			stores[i], errs[i] = Open(ctx, dsn)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
		defer stores[i].Close()
	}
	var applied int
	if err := stores[0].pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	if applied != len(ms) {
		t.Fatalf("schema_migrations has %d rows, want %d", applied, len(ms))
	}
	if err := stores[1].Ping(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestWithAdvisoryLock verifies non-blocking session advisory lock acquisition,
// contention exclusion, and release on the same pinned connection (integration;
// needs PROTOBAY_TEST_POSTGRES_DSN).
func TestWithAdvisoryLock(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	const lockKey int64 = 0x7062_6179_7465_7374

	held := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		acquired, err := s.WithAdvisoryLock(ctx, lockKey, func(context.Context) error {
			close(held)
			<-release
			return nil
		})
		if err != nil {
			done <- err
			return
		}
		if !acquired {
			done <- errors.New("first caller did not acquire lock")
			return
		}
		done <- nil
	}()

	<-held

	// While first caller holds lock, a second call returns acquired=false, err=nil without invoking fn.
	ran := false
	acquired, err := s.WithAdvisoryLock(ctx, lockKey, func(context.Context) error {
		ran = true
		return nil
	})
	if err != nil || acquired || ran {
		close(release)
		t.Fatalf("contended WithAdvisoryLock = (acquired=%v, err=%v, ran=%v), want (false, nil, false)", acquired, err, ran)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first WithAdvisoryLock: %v", err)
	}

	// After release, another call acquires the lock cleanly.
	acquired, err = s.WithAdvisoryLock(ctx, lockKey, func(context.Context) error {
		ran = true
		return nil
	})
	if err != nil || !acquired || !ran {
		t.Fatalf("post-release WithAdvisoryLock = (acquired=%v, err=%v, ran=%v), want (true, nil, true)", acquired, err, ran)
	}
}
