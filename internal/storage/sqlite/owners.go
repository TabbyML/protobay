package sqlite

import (
	"context"
	"fmt"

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
	_, err := s.q.ExecContext(ctx,
		`INSERT INTO owners (`+ownerColumns+`) VALUES (?, ?, ?, ?, ?, ?)`,
		o.ID, o.Name, o.Kind, o.Description, micros(o.CreateTime), micros(o.UpdateTime))
	if err != nil {
		return fmt.Errorf("sqlite: create owner: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetOwnerByID(ctx context.Context, id string) (storage.Owner, error) {
	return scanOwner(s.q.QueryRowContext(ctx, `SELECT `+ownerColumns+` FROM owners WHERE id = ?`, id))
}

func (s *Store) GetOwnerByName(ctx context.Context, name string) (storage.Owner, error) {
	return scanOwner(s.q.QueryRowContext(ctx, `SELECT `+ownerColumns+` FROM owners WHERE name = ?`, name))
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
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO users (id, is_admin, deactivated) VALUES (?, ?, ?)`,
			u.ID, u.Admin, u.Deactivated); err != nil {
			return fmt.Errorf("sqlite: create user: %w", mapWriteErr(err))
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
	return scanUser(s.q.QueryRowContext(ctx, userSelect+` WHERE o.id = ?`, id))
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (storage.User, error) {
	return scanUser(s.q.QueryRowContext(ctx, userSelect+` WHERE o.name = ?`, username))
}

// UpdateUser persists Admin, Deactivated and UpdateTime.
func (s *Store) UpdateUser(ctx context.Context, u storage.User) error {
	return s.withTx(ctx, func(tx *Store) error {
		res, err := tx.q.ExecContext(ctx,
			`UPDATE users SET is_admin = ?, deactivated = ? WHERE id = ?`, u.Admin, u.Deactivated, u.ID)
		if err != nil {
			return fmt.Errorf("sqlite: update user: %w", err)
		}
		if err := requireAffected(res); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE owners SET update_time = ? WHERE id = ?`, micros(u.UpdateTime), u.ID); err != nil {
			return fmt.Errorf("sqlite: update user owner: %w", err)
		}
		return nil
	})
}
