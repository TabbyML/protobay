package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

const ownerColumns = `id, name, kind, description, create_time, update_time`

func scanOwner(row interface{ Scan(...any) error }) (storage.Owner, error) {
	var (
		o              storage.Owner
		create, update int64
	)
	if err := row.Scan(&o.ID, &o.Name, &o.Kind, &o.Description, &create, &update); err != nil {
		return storage.Owner{}, mapReadErr(err)
	}
	o.CreateTime = fromMicros(create)
	o.UpdateTime = fromMicros(update)
	return o, nil
}

// CreateOwner inserts an owner row. Names are unique case-insensitively.
func (s *Store) CreateOwner(ctx context.Context, o storage.Owner) error {
	_, err := s.q.Exec(ctx,
		`INSERT INTO owners (`+ownerColumns+`) VALUES ($1, $2, $3, $4, $5, $6)`,
		o.ID, o.Name, o.Kind, o.Description, micros(o.CreateTime), micros(o.UpdateTime))
	if err != nil {
		return fmt.Errorf("postgres: create owner: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetOwnerByID(ctx context.Context, id string) (storage.Owner, error) {
	return scanOwner(s.q.QueryRow(ctx, `SELECT `+ownerColumns+` FROM owners WHERE id = $1`, id))
}

func (s *Store) GetOwnerByName(ctx context.Context, name string) (storage.Owner, error) {
	return scanOwner(s.q.QueryRow(ctx,
		`SELECT `+ownerColumns+` FROM owners WHERE lower(name) = lower($1)`, name))
}

// CreateUser inserts owners(kind=user) and users rows in one transaction.
func (s *Store) CreateUser(ctx context.Context, u storage.User) error {
	return s.withTx(ctx, func(tx *Store) error {
		if err := tx.CreateOwner(ctx, storage.Owner{
			ID:         u.ID,
			Name:       u.Username,
			Kind:       storage.OwnerKindUser,
			CreateTime: u.CreateTime,
			UpdateTime: u.UpdateTime,
		}); err != nil {
			return err
		}
		if _, err := tx.q.Exec(ctx,
			`INSERT INTO users (id, is_admin, deactivated) VALUES ($1, $2, $3)`,
			u.ID, u.Admin, u.Deactivated); err != nil {
			return fmt.Errorf("postgres: create user: %w", mapWriteErr(err))
		}
		return nil
	})
}

const userSelect = `SELECT o.id, o.name, u.is_admin, u.deactivated, o.create_time, o.update_time
FROM users u JOIN owners o ON o.id = u.id`

func scanUser(row interface{ Scan(...any) error }) (storage.User, error) {
	var (
		u              storage.User
		create, update int64
	)
	if err := row.Scan(&u.ID, &u.Username, &u.Admin, &u.Deactivated, &create, &update); err != nil {
		return storage.User{}, mapReadErr(err)
	}
	u.CreateTime = fromMicros(create)
	u.UpdateTime = fromMicros(update)
	return u, nil
}

func (s *Store) GetUserByID(ctx context.Context, id string) (storage.User, error) {
	return scanUser(s.q.QueryRow(ctx, userSelect+` WHERE o.id = $1`, id))
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (storage.User, error) {
	return scanUser(s.q.QueryRow(ctx, userSelect+` WHERE lower(o.name) = lower($1)`, username))
}

// UpdateUser persists Admin, Deactivated and UpdateTime.
func (s *Store) UpdateUser(ctx context.Context, u storage.User) error {
	return s.withTx(ctx, func(tx *Store) error {
		tag, err := tx.q.Exec(ctx,
			`UPDATE users SET is_admin = $1, deactivated = $2 WHERE id = $3`, u.Admin, u.Deactivated, u.ID)
		if err != nil {
			return fmt.Errorf("postgres: update user: %w", err)
		}
		if err := requireAffected(tag); err != nil {
			return err
		}
		if _, err := tx.q.Exec(ctx,
			`UPDATE owners SET update_time = $1 WHERE id = $2`, micros(u.UpdateTime), u.ID); err != nil {
			return fmt.Errorf("postgres: update user owner: %w", err)
		}
		return nil
	})
}

// UpdateOwner persists Description and UpdateTime.
func (s *Store) UpdateOwner(ctx context.Context, o storage.Owner) error {
	tag, err := s.q.Exec(ctx,
		`UPDATE owners SET description = $1, update_time = $2 WHERE id = $3`,
		o.Description, micros(o.UpdateTime), o.ID)
	if err != nil {
		return fmt.Errorf("postgres: update owner: %w", err)
	}
	return requireAffected(tag)
}

// DeleteOwner deletes an organization and cascades its memberships. It returns
// storage.ErrNotFound when id is not an organization and storage.ErrInUse when
// the organization still owns modules.
func (s *Store) DeleteOwner(ctx context.Context, id string) error {
	return s.withTx(ctx, func(tx *Store) error {
		var kind storage.OwnerKind
		if err := tx.q.QueryRow(ctx, `SELECT kind FROM owners WHERE id = $1`, id).Scan(&kind); err != nil {
			return mapReadErr(err)
		}
		if kind != storage.OwnerKindOrganization {
			return storage.ErrNotFound
		}
		var hasModules bool
		if err := tx.q.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM modules WHERE owner_id = $1)`, id).Scan(&hasModules); err != nil {
			return fmt.Errorf("postgres: check owner modules: %w", err)
		}
		if hasModules {
			return storage.ErrInUse
		}
		if _, err := tx.q.Exec(ctx, `DELETE FROM owners WHERE id = $1`, id); err != nil {
			return fmt.Errorf("postgres: delete owner: %w", mapDeleteErr(err))
		}
		return nil
	})
}

// ListOwners pages owners ordered by create_time (ties broken by id), optionally
// filtered by kind and a case-insensitive name substring.
func (s *Store) ListOwners(ctx context.Context, q storage.ListOwnersQuery) ([]storage.Owner, string, error) {
	limit, offset, err := storage.PageBounds(q.Page)
	if err != nil {
		return nil, "", err
	}
	dir := orderDir(q.Desc)
	var a args
	query := `SELECT ` + ownerColumns + ` FROM owners WHERE TRUE`
	if q.Kind != 0 {
		query += ` AND kind = ` + a.add(q.Kind)
	}
	if q.NameQuery != "" {
		query += ` AND strpos(lower(name), lower(` + a.add(q.NameQuery) + `)) > 0`
	}
	query += ` ORDER BY create_time ` + dir + `, id ` + dir +
		` LIMIT ` + a.add(limit+1) + ` OFFSET ` + a.add(offset)
	rows, err := s.q.Query(ctx, query, a...)
	if err != nil {
		return nil, "", fmt.Errorf("postgres: list owners: %w", err)
	}
	defer rows.Close()
	var out []storage.Owner
	for rows.Next() {
		o, err := scanOwner(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("postgres: list owners: %w", err)
	}
	next := storage.NextPageToken(limit, offset, len(out))
	if len(out) > limit {
		out = out[:limit]
	}
	return out, next, nil
}

// SetUserPasswordHash stores hash ("" clears it) and bumps the user's UpdateTime.
func (s *Store) SetUserPasswordHash(ctx context.Context, userID, hash string, at time.Time) error {
	return s.withTx(ctx, func(tx *Store) error {
		tag, err := tx.q.Exec(ctx, `UPDATE users SET password_hash = $1 WHERE id = $2`, hash, userID)
		if err != nil {
			return fmt.Errorf("postgres: set password hash: %w", err)
		}
		if err := requireAffected(tag); err != nil {
			return err
		}
		if _, err := tx.q.Exec(ctx,
			`UPDATE owners SET update_time = $1 WHERE id = $2`, micros(at), userID); err != nil {
			return fmt.Errorf("postgres: set password hash owner: %w", err)
		}
		return nil
	})
}

// GetUserPasswordHash returns the stored hash, "" when unset.
func (s *Store) GetUserPasswordHash(ctx context.Context, userID string) (string, error) {
	var hash string
	if err := s.q.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&hash); err != nil {
		return "", mapReadErr(err)
	}
	return hash, nil
}
