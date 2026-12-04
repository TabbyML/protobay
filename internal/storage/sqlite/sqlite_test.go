package sqlite

import (
	"context"
	"crypto/sha3"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

// baseTime is a fixed, microsecond-aligned timestamp for deterministic tests.
var baseTime = time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "protobay.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func digest(s string) []byte { return sha3.SumSHAKE256([]byte(s), 64) }

func mustCreateUser(t *testing.T, s *Store, username string) storage.User {
	t.Helper()
	u := storage.User{ID: storage.NewID(), Username: username, CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return u
}

func mustCreateModule(t *testing.T, s *Store, ownerID, name string) storage.Module {
	t.Helper()
	m := storage.Module{
		ID: storage.NewID(), OwnerID: ownerID, Name: name, Visibility: storage.VisibilityPublic,
		State: storage.ModuleStateActive, DefaultLabelName: "main", CreateTime: baseTime, UpdateTime: baseTime,
	}
	if err := s.CreateModule(context.Background(), m); err != nil {
		t.Fatalf("CreateModule(%s): %v", name, err)
	}
	return m
}

func newCommit(m storage.Module, userID, seed string, at time.Time) storage.Commit {
	return storage.Commit{
		ID:              storage.NewID(),
		OwnerID:         m.OwnerID,
		ModuleID:        m.ID,
		B5Digest:        digest("b5" + seed),
		B4Digest:        digest("b4" + seed),
		V1BufYAMLDigest: digest("yaml" + seed),
		CreatedByUserID: userID,
		CreateTime:      at,
	}
}

func mustCreateCommit(t *testing.T, s *Store, c storage.Commit) storage.Commit {
	t.Helper()
	if err := s.CreateCommit(context.Background(), c); err != nil {
		t.Fatalf("CreateCommit: %v", err)
	}
	return c
}

func countRows(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestOpenAppliesMigrationsAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "protobay.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := countRows(t, s, "schema_migrations"); got != 11 {
		t.Fatalf("schema_migrations rows = %d, want 11", got)
	}
	for _, table := range []string{"owners", "users", "tokens", "modules", "commits", "commit_files",
		"commit_deps", "labels", "label_history", "org_members", "device_authorizations", "external_identities",
		"external_commits", "external_commit_files", "external_commit_deps", "commit_external_deps", "webhooks",
		"web_sessions"} {
		countRows(t, s, table)
	}
	mustCreateUser(t, s, "alice")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if got := countRows(t, s2, "schema_migrations"); got != 11 {
		t.Fatalf("schema_migrations rows after reopen = %d, want 11", got)
	}
	if _, err := s2.GetUserByUsername(ctx, "alice"); err != nil {
		t.Fatalf("data lost after reopen: %v", err)
	}
}

func TestPragmas(t *testing.T) {
	s := openTestStore(t)
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var fk int
	if err := s.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d, want 1", fk)
	}
	var busy int
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busy)
	}
}

func TestPingAndClose(t *testing.T) {
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "protobay.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Ping(context.Background()); err == nil {
		t.Fatal("Ping after Close succeeded")
	}
}

func TestWithTxRollback(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	sentinel := errors.New("boom")
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateUser(ctx, storage.User{ID: storage.NewID(), Username: "bob",
			CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		if err := tx.CreateOwner(ctx, storage.Owner{ID: storage.NewID(), Name: "acme",
			Kind: storage.OwnerKindOrganization, CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		// Visible inside the transaction.
		if _, err := tx.GetUserByUsername(ctx, "bob"); err != nil {
			return fmt.Errorf("read inside tx: %w", err)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("WithTx err = %v, want sentinel", err)
	}
	for _, table := range []string{"owners", "users"} {
		if n := countRows(t, s, table); n != 0 {
			t.Fatalf("%s rows after rollback = %d, want 0", table, n)
		}
	}
}

func TestWithTxCommitAndNestedReuse(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateUser(ctx, storage.User{ID: storage.NewID(), Username: "carol",
			CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		return tx.WithTx(ctx, func(inner storage.MetadataStore) error {
			if inner != tx {
				return errors.New("nested WithTx did not reuse the transaction")
			}
			return inner.CreateOwner(ctx, storage.Owner{ID: storage.NewID(), Name: "org",
				Kind: storage.OwnerKindOrganization, CreateTime: baseTime, UpdateTime: baseTime})
		})
	})
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	if n := countRows(t, s, "owners"); n != 2 {
		t.Fatalf("owners = %d, want 2", n)
	}
}

func TestWithTxNestedErrorRollsBackOuter(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	sentinel := errors.New("inner")
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateOwner(ctx, storage.Owner{ID: storage.NewID(), Name: "org",
			Kind: storage.OwnerKindOrganization, CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		return tx.WithTx(ctx, func(storage.MetadataStore) error { return sentinel })
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
	if n := countRows(t, s, "owners"); n != 0 {
		t.Fatalf("owners = %d, want 0", n)
	}
}

func TestCloseInsideTxFails(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error { return tx.Close() })
	if err == nil {
		t.Fatal("Close inside WithTx succeeded, want error")
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("store unusable after tx Close attempt: %v", err)
	}
}

func TestCreateCommitIsAtomic(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "dave")
	m := mustCreateModule(t, s, u.ID, "mod")
	c := newCommit(m, u.ID, "x", baseTime)
	c.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("a")},
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("dup")}, // duplicate PK
	}
	if err := s.CreateCommit(ctx, c); err == nil {
		t.Fatal("CreateCommit with duplicate file path succeeded")
	}
	for _, table := range []string{"commits", "commit_files"} {
		if n := countRows(t, s, table); n != 0 {
			t.Fatalf("%s rows = %d after failed CreateCommit, want 0", table, n)
		}
	}
}

func TestConcurrentLabelWrites(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "erin")
	m := mustCreateModule(t, s, u.ID, "mod")
	c1 := mustCreateCommit(t, s, newCommit(m, u.ID, "1", baseTime))
	c2 := mustCreateCommit(t, s, newCommit(m, u.ID, "2", baseTime.Add(time.Second)))

	const workers = 8
	const iterations = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				commit := c1.ID
				if i%2 == 1 {
					commit = c2.ID
				}
				// Every worker writes its own label and also races on a shared one.
				if _, err := s.UpsertLabel(ctx, m.ID, fmt.Sprintf("w%d", w), commit, u.ID, baseTime); err != nil {
					errs <- err
				}
				if _, err := s.UpsertLabel(ctx, m.ID, "shared", commit, u.ID, baseTime); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent UpsertLabel: %v", err)
	}
	labels, _, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, Page: storage.Page{Size: 250}})
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != workers+1 {
		t.Fatalf("labels = %d, want %d", len(labels), workers+1)
	}
	for w := 0; w < workers; w++ {
		l, err := s.GetLabelByName(ctx, m.ID, fmt.Sprintf("w%d", w))
		if err != nil {
			t.Fatal(err)
		}
		hist, _, err := s.ListLabelHistory(ctx, l.ID, storage.Page{Size: 250}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(hist) != iterations {
			t.Fatalf("label w%d history = %d, want %d", w, len(hist), iterations)
		}
	}
}
