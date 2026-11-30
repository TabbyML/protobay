// Package sqlite implements storage.MetadataStore on SQLite using the pure-Go
// modernc.org/sqlite driver. Schema migrations are embedded and applied on Open.
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	sqlitedriver "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

const (
	defaultPageSize = 50
	maxPageSize     = 250
)

var _ storage.MetadataStore = (*Store)(nil)

// querier is the subset of *sql.DB and *sql.Tx used by the store methods.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store is a SQLite-backed storage.MetadataStore. The Store returned by Open
// runs statements on the connection pool; the Store passed to a WithTx
// callback runs them on that transaction.
type Store struct {
	db *sql.DB
	q  querier
	tx *sql.Tx // non-nil inside WithTx
}

// dsn builds the connection string with the pragmas required by the spec (§5).
func dsn(path string) string {
	return "file:" + path +
		"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)&_txlock=immediate"
}

// Open opens (creating if needed) the database at path and applies pending migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("sqlite: create dir %s: %w", dir, err)
		}
	}
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	s := &Store{db: db, q: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

type migration struct {
	version int
	name    string
}

// migrations lists the embedded migration files ordered by numeric prefix.
func migrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("sqlite: read migrations: %w", err)
	}
	var out []migration
	for _, e := range entries {
		prefix, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("sqlite: migration %q lacks a version prefix", e.Name())
		}
		v, err := strconv.Atoi(prefix)
		if err != nil {
			return nil, fmt.Errorf("sqlite: migration %q: %w", e.Name(), err)
		}
		out = append(out, migration{version: v, name: e.Name()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// migrate applies every embedded migration not yet recorded in schema_migrations,
// in order, inside one transaction.
func (s *Store) migrate(ctx context.Context) error {
	ms, err := migrations()
	if err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *Store) error {
		if _, err := tx.q.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  applied_at INTEGER NOT NULL
)`); err != nil {
			return fmt.Errorf("sqlite: create schema_migrations: %w", err)
		}
		applied := map[int]bool{}
		rows, err := tx.q.QueryContext(ctx, `SELECT version FROM schema_migrations`)
		if err != nil {
			return fmt.Errorf("sqlite: read schema_migrations: %w", err)
		}
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return err
			}
			applied[v] = true
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, m := range ms {
			if applied[m.version] {
				continue
			}
			script, err := fs.ReadFile(migrationFS, "migrations/"+m.name)
			if err != nil {
				return fmt.Errorf("sqlite: read migration %s: %w", m.name, err)
			}
			if _, err := tx.q.ExecContext(ctx, string(script)); err != nil {
				return fmt.Errorf("sqlite: apply migration %s: %w", m.name, err)
			}
			if _, err := tx.q.ExecContext(ctx,
				`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
				m.version, time.Now().UnixMicro()); err != nil {
				return fmt.Errorf("sqlite: record migration %s: %w", m.name, err)
			}
		}
		return nil
	})
}

// WithTx runs fn in one write transaction (BEGIN IMMEDIATE via _txlock).
// When called on a Store already bound to a transaction, fn reuses it.
func (s *Store) WithTx(ctx context.Context, fn func(tx storage.MetadataStore) error) error {
	return s.withTx(ctx, func(tx *Store) error { return fn(tx) })
}

// withTx is WithTx with a concrete *Store callback for internal multi-statement writes.
func (s *Store) withTx(ctx context.Context, fn func(tx *Store) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(&Store{db: s.db, q: tx, tx: tx}); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit: %w", err)
	}
	return nil
}

// Ping verifies the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	if err := s.q.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		return fmt.Errorf("sqlite: ping: %w", err)
	}
	return nil
}

// Close closes the database. It must not be called on a transaction-bound Store.
func (s *Store) Close() error {
	if s.tx != nil {
		return errors.New("sqlite: Close called inside WithTx")
	}
	return s.db.Close()
}

// sqliteCode returns the extended SQLite result code of err, or 0.
func sqliteCode(err error) int {
	var se *sqlitedriver.Error
	if errors.As(err, &se) {
		return se.Code()
	}
	return 0
}

// mapWriteErr converts unique/primary-key violations to storage.ErrAlreadyExists.
func mapWriteErr(err error) error {
	switch sqliteCode(err) {
	case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
		return fmt.Errorf("%w: %v", storage.ErrAlreadyExists, err)
	}
	return err
}

// mapReadErr converts sql.ErrNoRows to storage.ErrNotFound.
func mapReadErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return storage.ErrNotFound
	}
	return err
}

// requireAffected returns storage.ErrNotFound when res affected no rows.
func requireAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// micros encodes t as unix microseconds.
func micros(t time.Time) int64 { return t.UnixMicro() }

// fromMicros decodes unix microseconds as a UTC time.
func fromMicros(v int64) time.Time { return time.UnixMicro(v).UTC() }

func nullMicros(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMicro(), Valid: true}
}

func fromNullMicros(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMicros(v.Int64)
	return &t
}

// nullString maps "" to NULL (used for optional user references).
func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

// pageBounds returns LIMIT and OFFSET for p. Size 0 => 50; sizes above 250 are capped.
func pageBounds(p storage.Page) (limit, offset int, err error) {
	limit = p.Size
	if limit <= 0 {
		limit = defaultPageSize
	}
	if limit > maxPageSize {
		limit = maxPageSize
	}
	if p.Token == "" {
		return limit, 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(p.Token)
	if err != nil {
		return 0, 0, fmt.Errorf("sqlite: invalid page token %q", p.Token)
	}
	offset, err = strconv.Atoi(string(raw))
	if err != nil || offset < 0 {
		return 0, 0, fmt.Errorf("sqlite: invalid page token %q", p.Token)
	}
	return limit, offset, nil
}

// nextPageToken returns the token for the page after offset when more rows exist.
// Callers query limit+1 rows; got is the number of rows returned.
func nextPageToken(limit, offset, got int) string {
	if got <= limit {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + limit)))
}

// orderDir returns the SQL sort direction.
func orderDir(desc bool) string {
	if desc {
		return "DESC"
	}
	return "ASC"
}
