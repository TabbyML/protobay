package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

const tokenColumns = `id, user_id, token_hash, note, scope, owner_id, create_time, expire_time, last_used_time`

func scanToken(row interface{ Scan(...any) error }) (storage.Token, error) {
	var (
		t                storage.Token
		create           int64
		expire, lastUsed *int64
	)
	if err := row.Scan(&t.ID, &t.UserID, &t.Hash, &t.Note, &t.Scope, &t.OwnerID, &create, &expire, &lastUsed); err != nil {
		return storage.Token{}, mapReadErr(err)
	}
	t.CreateTime = fromMicros(create)
	t.ExpireTime = fromNullMicros(expire)
	t.LastUsedTime = fromNullMicros(lastUsed)
	return t, nil
}

func (s *Store) CreateToken(ctx context.Context, t storage.Token) error {
	scope := t.Scope
	if scope == "" {
		scope = storage.TokenScopeWrite
	}
	_, err := s.q.Exec(ctx,
		`INSERT INTO tokens (`+tokenColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		t.ID, t.UserID, t.Hash, t.Note, scope, t.OwnerID, micros(t.CreateTime), nullMicros(t.ExpireTime), nullMicros(t.LastUsedTime))
	if err != nil {
		return fmt.Errorf("postgres: create token: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetTokenByHash(ctx context.Context, hash []byte) (storage.Token, error) {
	return scanToken(s.q.QueryRow(ctx, `SELECT `+tokenColumns+` FROM tokens WHERE token_hash = $1`, hash))
}

func (s *Store) GetTokenByID(ctx context.Context, id string) (storage.Token, error) {
	return scanToken(s.q.QueryRow(ctx, `SELECT `+tokenColumns+` FROM tokens WHERE id = $1`, id))
}

// TouchToken sets last_used_time.
func (s *Store) TouchToken(ctx context.Context, id string, at time.Time) error {
	tag, err := s.q.Exec(ctx, `UPDATE tokens SET last_used_time = $1 WHERE id = $2`, micros(at), id)
	if err != nil {
		return fmt.Errorf("postgres: touch token: %w", err)
	}
	return requireAffected(tag)
}

// ListTokensForUser returns the user's tokens ordered by creation time.
func (s *Store) ListTokensForUser(ctx context.Context, userID string) ([]storage.Token, error) {
	rows, err := s.q.Query(ctx,
		`SELECT `+tokenColumns+` FROM tokens WHERE user_id = $1 ORDER BY create_time, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list tokens: %w", err)
	}
	defer rows.Close()
	var out []storage.Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteToken(ctx context.Context, id string) error {
	tag, err := s.q.Exec(ctx, `DELETE FROM tokens WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("postgres: delete token: %w", err)
	}
	return requireAffected(tag)
}
