// Package postgres implements storage.MetadataStore on PostgreSQL using pgxpool.
// Schema migrations are embedded and applied on Open under a session advisory lock.
package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/TabbyML/protobay/internal/storage"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Advisory lock keys (ASCII "pbaymigr" / "pbaywrit"). Both are database-wide.
const (
	// migrateLockKey is held (session level) while migrations are applied so
	// concurrent replicas do not race.
	migrateLockKey int64 = 0x7062_6179_6d69_6772
	// writeLockKey is taken (transaction level) by every WithTx so write
	// transactions are globally serialized, matching SQLite BEGIN IMMEDIATE.
	writeLockKey int64 = 0x7062_6179_7772_6974
)

// PostgreSQL SQLSTATE codes mapped to storage sentinels.
const (
	sqlStateUniqueViolation     = "23505"
	sqlStateForeignKeyViolation = "23503"
)

var (
	_ storage.MetadataStore  = (*Store)(nil)
	_ storage.AdvisoryLocker = (*Store)(nil)
)

// querier is the subset of *pgxpool.Pool and pgx.Tx used by the store methods.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store is a PostgreSQL-backed storage.MetadataStore. The Store returned by
// Open runs statements on the pool; the Store passed to a WithTx callback runs
// them on that transaction.
type Store struct {
	pool *pgxpool.Pool
	q    querier
	tx   pgx.Tx // non-nil inside WithTx
}

// Open connects to dsn (a libpq keyword/value string or postgres:// URL; pool
// settings such as pool_max_conns are DSN parameters), verifies the connection
// and applies pending migrations.
func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: open: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	s := &Store{pool: pool, q: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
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
		return nil, fmt.Errorf("postgres: read migrations: %w", err)
	}
	var out []migration
	for _, e := range entries {
		prefix, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("postgres: migration %q lacks a version prefix", e.Name())
		}
		v, err := strconv.Atoi(prefix)
		if err != nil {
			return nil, fmt.Errorf("postgres: migration %q: %w", e.Name(), err)
		}
		out = append(out, migration{version: v, name: e.Name()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// migrate applies every embedded migration not yet recorded in
// schema_migrations, one transaction per file, while holding the migrate
// advisory lock on a dedicated connection.
func (s *Store) migrate(ctx context.Context) (err error) {
	ms, err := migrations()
	if err != nil {
		return err
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("postgres: acquire migrate connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrateLockKey); err != nil {
		return fmt.Errorf("postgres: acquire migrate lock: %w", err)
	}
	defer func() {
		unlockCtx := context.WithoutCancel(ctx)
		if _, unlockErr := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrateLockKey); unlockErr != nil {
			// Closing the session releases the lock; never return a locked connection to the pool.
			_ = conn.Conn().Close(unlockCtx)
			if err == nil {
				err = fmt.Errorf("postgres: release migrate lock: %w", unlockErr)
			}
		}
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  applied_at BIGINT NOT NULL
)`); err != nil {
		return fmt.Errorf("postgres: create schema_migrations: %w", err)
	}
	applied := map[int]bool{}
	rows, err := conn.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("postgres: read schema_migrations: %w", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres: read schema_migrations: %w", err)
	}

	for _, m := range ms {
		if applied[m.version] {
			continue
		}
		script, err := fs.ReadFile(migrationFS, "migrations/"+m.name)
		if err != nil {
			return fmt.Errorf("postgres: read migration %s: %w", m.name, err)
		}
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			// No arguments => simple protocol, which allows multi-statement scripts.
			if _, err := tx.Exec(ctx, string(script)); err != nil {
				return fmt.Errorf("postgres: apply migration %s: %w", m.name, err)
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`,
				m.version, time.Now().UnixMicro()); err != nil {
				return fmt.Errorf("postgres: record migration %s: %w", m.name, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// WithTx runs fn in one READ COMMITTED transaction that first takes the global
// write advisory lock. When called on a Store already bound to a transaction,
// fn reuses it. The transaction is rolled back when fn returns an error or panics.
func (s *Store) WithTx(ctx context.Context, fn func(tx storage.MetadataStore) error) error {
	return s.withTx(ctx, func(tx *Store) error { return fn(tx) })
}

// withTx is WithTx with a concrete *Store callback for internal multi-statement writes.
func (s *Store) withTx(ctx context.Context, fn func(tx *Store) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("postgres: begin: %w", err)
	}
	rollback := func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }
	defer func() {
		if p := recover(); p != nil {
			rollback()
			panic(p)
		}
	}()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, writeLockKey); err != nil {
		rollback()
		return fmt.Errorf("postgres: acquire write lock: %w", err)
	}
	if err := fn(&Store{pool: s.pool, q: tx, tx: tx}); err != nil {
		rollback()
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit: %w", mapWriteErr(err))
	}
	return nil
}

// WithAdvisoryLock attempts a non-blocking session advisory lock for key on a
// dedicated pinned connection from the pool. When acquired, fn runs while the
// lock is held and pg_advisory_unlock(key) is guaranteed to run on the same
// connection before it is returned to the pool. If another session already
// holds key, fn is not called and (false, nil) is returned.
func (s *Store) WithAdvisoryLock(ctx context.Context, key int64, fn func(context.Context) error) (acquired bool, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("postgres: acquire advisory lock connection: %w", err)
	}
	defer conn.Release()

	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&acquired); err != nil {
		return false, fmt.Errorf("postgres: try advisory lock %d: %w", key, err)
	}
	if !acquired {
		return false, nil
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var unlocked bool
		if unlockErr := conn.QueryRow(unlockCtx, `SELECT pg_advisory_unlock($1)`, key).Scan(&unlocked); unlockErr != nil || !unlocked {
			// Closing the session releases the lock; never return a locked connection to the pool.
			_ = conn.Conn().Close(unlockCtx)
			if err == nil && unlockErr != nil {
				err = fmt.Errorf("postgres: release advisory lock %d: %w", key, unlockErr)
			}
		}
	}()

	return true, fn(ctx)
}

// Ping verifies the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	if err := s.q.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil {
		return fmt.Errorf("postgres: ping: %w", err)
	}
	return nil
}

// Close closes the pool. It must not be called on a transaction-bound Store.
func (s *Store) Close() error {
	if s.tx != nil {
		return errors.New("postgres: Close called inside WithTx")
	}
	s.pool.Close()
	return nil
}

// sqlState returns the SQLSTATE of err, or "".
func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// mapWriteErr maps insert/update failures: unique violations to
// storage.ErrAlreadyExists and foreign-key violations (a referenced row is
// missing) to storage.ErrNotFound.
func mapWriteErr(err error) error {
	switch sqlState(err) {
	case sqlStateUniqueViolation:
		return fmt.Errorf("%w: %v", storage.ErrAlreadyExists, err)
	case sqlStateForeignKeyViolation:
		return fmt.Errorf("%w: %v", storage.ErrNotFound, err)
	}
	return err
}

// mapDeleteErr maps foreign-key violations on delete (the row is still
// referenced) to storage.ErrInUse.
func mapDeleteErr(err error) error {
	if sqlState(err) == sqlStateForeignKeyViolation {
		return fmt.Errorf("%w: %v", storage.ErrInUse, err)
	}
	return err
}

// mapReadErr converts pgx.ErrNoRows to storage.ErrNotFound.
func mapReadErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.ErrNotFound
	}
	return err
}

// requireAffected returns storage.ErrNotFound when tag affected no rows.
func requireAffected(tag pgconn.CommandTag) error {
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// micros encodes t as unix microseconds.
func micros(t time.Time) int64 { return t.UnixMicro() }

// fromMicros decodes unix microseconds as a UTC time.
func fromMicros(v int64) time.Time { return time.UnixMicro(v).UTC() }

func nullMicros(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	v := t.UnixMicro()
	return &v
}

func fromNullMicros(v *int64) *time.Time {
	if v == nil {
		return nil
	}
	t := fromMicros(*v)
	return &t
}

// nullString maps "" to NULL (used for optional user references).
func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func fromNullString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// orderDir returns the SQL sort direction.
func orderDir(desc bool) string {
	if desc {
		return "DESC"
	}
	return "ASC"
}

// args accumulates positional query arguments and returns their $n placeholders.
type args []any

func (a *args) add(v any) string {
	*a = append(*a, v)
	return "$" + strconv.Itoa(len(*a))
}
