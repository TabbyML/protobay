package sqlite

import (
	"context"
	"fmt"
	"time"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/TabbyML/protobay/internal/storage"
)

const webSessionColumns = `id, user_id, expires_at, created_at`

func scanWebSession(row interface{ Scan(...any) error }) (storage.WebSession, error) {
	var (
		ws               storage.WebSession
		expires, created int64
	)
	if err := row.Scan(&ws.ID, &ws.UserID, &expires, &created); err != nil {
		return storage.WebSession{}, mapReadErr(err)
	}
	ws.ExpiresAt = fromMicros(expires)
	ws.CreatedAt = fromMicros(created)
	return ws, nil
}

// CreateWebSession inserts a new server-side Web UI session.
func (s *Store) CreateWebSession(ctx context.Context, sess storage.WebSession) error {
	_, err := s.q.ExecContext(ctx,
		`INSERT INTO web_sessions (`+webSessionColumns+`) VALUES (?, ?, ?, ?)`,
		sess.ID, sess.UserID, micros(sess.ExpiresAt), micros(sess.CreatedAt))
	if err != nil {
		if sqliteCode(err) == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
			return fmt.Errorf("sqlite: create web session: %w: %v", storage.ErrNotFound, err)
		}
		return fmt.Errorf("sqlite: create web session: %w", mapWriteErr(err))
	}
	return nil
}

// GetWebSession fetches a server-side Web UI session by ID.
func (s *Store) GetWebSession(ctx context.Context, id string) (storage.WebSession, error) {
	return scanWebSession(s.q.QueryRowContext(ctx,
		`SELECT `+webSessionColumns+` FROM web_sessions WHERE id = ?`, id))
}

// DeleteWebSession removes one session by ID. Deleting a missing ID is a no-op.
func (s *Store) DeleteWebSession(ctx context.Context, id string) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM web_sessions WHERE id = ?`, id); err != nil {
		return fmt.Errorf("sqlite: delete web session: %w", err)
	}
	return nil
}

// DeleteUserWebSessions removes every session belonging to userID.
func (s *Store) DeleteUserWebSessions(ctx context.Context, userID string) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("sqlite: delete user web sessions: %w", err)
	}
	return nil
}

// DeleteExpiredWebSessions removes sessions whose expires_at is strictly before before.
func (s *Store) DeleteExpiredWebSessions(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.q.ExecContext(ctx, `DELETE FROM web_sessions WHERE expires_at < ?`, micros(before))
	if err != nil {
		return 0, fmt.Errorf("sqlite: delete expired web sessions: %w", err)
	}
	return res.RowsAffected()
}
