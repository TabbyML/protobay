package sqlite

import (
	"context"
	"fmt"

	"github.com/icycodes/protobay/internal/storage"
)

const externalIdentityColumns = `provider, subject, user_id, create_time`

func scanExternalIdentity(row interface{ Scan(...any) error }) (storage.ExternalIdentity, error) {
	var (
		id     storage.ExternalIdentity
		create int64
	)
	if err := row.Scan(&id.Provider, &id.Subject, &id.UserID, &create); err != nil {
		return storage.ExternalIdentity{}, mapReadErr(err)
	}
	id.CreateTime = fromMicros(create)
	return id, nil
}

// CreateExternalIdentity links (provider, subject) to a user. A duplicate pair
// returns storage.ErrAlreadyExists; an unknown user returns storage.ErrNotFound.
func (s *Store) CreateExternalIdentity(ctx context.Context, id storage.ExternalIdentity) error {
	res, err := s.q.ExecContext(ctx, `INSERT INTO external_identities (`+externalIdentityColumns+`)
SELECT ?, ?, ?, ?
WHERE EXISTS (SELECT 1 FROM users WHERE id = ?)`,
		id.Provider, id.Subject, id.UserID, micros(id.CreateTime), id.UserID)
	if err != nil {
		return fmt.Errorf("sqlite: create external identity: %w", mapWriteErr(err))
	}
	return requireAffected(res)
}

func (s *Store) GetExternalIdentity(ctx context.Context, provider, subject string) (storage.ExternalIdentity, error) {
	return scanExternalIdentity(s.q.QueryRowContext(ctx,
		`SELECT `+externalIdentityColumns+` FROM external_identities WHERE provider = ? AND subject = ?`,
		provider, subject))
}

func (s *Store) GetExternalIdentityByUser(ctx context.Context, userID string) (storage.ExternalIdentity, error) {
	return scanExternalIdentity(s.q.QueryRowContext(ctx,
		`SELECT `+externalIdentityColumns+` FROM external_identities WHERE user_id = ?
ORDER BY create_time, provider, subject LIMIT 1`, userID))
}
