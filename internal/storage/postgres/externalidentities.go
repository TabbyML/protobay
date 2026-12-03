package postgres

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
	tag, err := s.q.Exec(ctx, `INSERT INTO external_identities (`+externalIdentityColumns+`)
SELECT $1::text, $2::text, $3::text, $4::bigint
WHERE EXISTS (SELECT 1 FROM users WHERE id = $3::text)`,
		id.Provider, id.Subject, id.UserID, micros(id.CreateTime))
	if err != nil {
		return fmt.Errorf("postgres: create external identity: %w", mapWriteErr(err))
	}
	return requireAffected(tag)
}

func (s *Store) GetExternalIdentity(ctx context.Context, provider, subject string) (storage.ExternalIdentity, error) {
	return scanExternalIdentity(s.q.QueryRow(ctx,
		`SELECT `+externalIdentityColumns+` FROM external_identities WHERE provider = $1 AND subject = $2`,
		provider, subject))
}

func (s *Store) GetExternalIdentityByUser(ctx context.Context, userID string) (storage.ExternalIdentity, error) {
	return scanExternalIdentity(s.q.QueryRow(ctx,
		`SELECT `+externalIdentityColumns+` FROM external_identities WHERE user_id = $1
ORDER BY create_time, provider, subject LIMIT 1`, userID))
}
