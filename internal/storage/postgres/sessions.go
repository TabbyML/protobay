package postgres

import (
	"context"
	"fmt"
	"time"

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
	_, err := s.q.Exec(ctx,
		`INSERT INTO web_sessions (`+webSessionColumns+`) VALUES ($1, $2, $3, $4)`,
		sess.ID, sess.UserID, micros(sess.ExpiresAt), micros(sess.CreatedAt))
	if err != nil {
		return fmt.Errorf("postgres: create web session: %w", mapWriteErr(err))
	}
	return nil
}

// GetWebSession fetches a server-side Web UI session by ID.
func (s *Store) GetWebSession(ctx context.Context, id string) (storage.WebSession, error) {
	return scanWebSession(s.q.QueryRow(ctx,
		`SELECT `+webSessionColumns+` FROM web_sessions WHERE id = $1`, id))
}

// DeleteWebSession removes one session by ID. Deleting a missing ID is a no-op.
func (s *Store) DeleteWebSession(ctx context.Context, id string) error {
	if _, err := s.q.Exec(ctx, `DELETE FROM web_sessions WHERE id = $1`, id); err != nil {
		return fmt.Errorf("postgres: delete web session: %w", err)
	}
	return nil
}

// DeleteUserWebSessions removes every session belonging to userID.
func (s *Store) DeleteUserWebSessions(ctx context.Context, userID string) error {
	if _, err := s.q.Exec(ctx, `DELETE FROM web_sessions WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("postgres: delete user web sessions: %w", err)
	}
	return nil
}

// DeleteExpiredWebSessions removes sessions whose expires_at is strictly before before.
func (s *Store) DeleteExpiredWebSessions(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.q.Exec(ctx, `DELETE FROM web_sessions WHERE expires_at < $1`, micros(before))
	if err != nil {
		return 0, fmt.Errorf("postgres: delete expired web sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}
