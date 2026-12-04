package sqlite

import (
	"context"
	"fmt"
	"time"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/TabbyML/protobay/internal/storage"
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

// ListUsers returns all users ordered deterministically by case-insensitive username (ties broken by id).
func (s *Store) ListUsers(ctx context.Context) ([]storage.User, error) {
	rows, err := s.q.QueryContext(ctx, userSelect+` ORDER BY lower(o.name), o.id`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list users: %w", err)
	}
	defer rows.Close()
	var out []storage.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list users: %w", err)
	}
	return out, nil
}

// ListInactiveUsers returns non-admin users whose most recent activity is
// strictly before cutoff, ordered by last_activity ASC, lower(username) ASC, id ASC.
func (s *Store) ListInactiveUsers(ctx context.Context, cutoff time.Time) ([]storage.InactiveUser, error) {
	const query = `WITH activity AS (
  SELECT
    o.id,
    o.name,
    u.is_admin,
    u.deactivated,
    o.create_time,
    o.update_time,
    MAX(
      o.create_time,
      o.update_time,
      COALESCE((SELECT MAX(t.create_time) FROM tokens t WHERE t.user_id = u.id), o.create_time),
      COALESCE((SELECT MAX(t.last_used_time) FROM tokens t WHERE t.user_id = u.id), o.create_time),
      COALESCE((SELECT MAX(c.create_time) FROM commits c WHERE c.owner_id = u.id OR c.created_by_user_id = u.id), o.create_time)
    ) AS last_activity,
    (SELECT COUNT(*) FROM modules m WHERE m.owner_id = u.id) AS module_count,
    (SELECT COUNT(*) FROM tokens t WHERE t.user_id = u.id) AS token_count
  FROM users u
  JOIN owners o ON o.id = u.id
  WHERE u.is_admin = 0
)
SELECT id, name, is_admin, deactivated, create_time, update_time, last_activity, module_count, token_count
FROM activity
WHERE last_activity < ?
ORDER BY last_activity ASC, lower(name) ASC, id ASC`

	rows, err := s.q.QueryContext(ctx, query, micros(cutoff))
	if err != nil {
		return nil, fmt.Errorf("sqlite: list inactive users: %w", err)
	}
	defer rows.Close()

	var out []storage.InactiveUser
	for rows.Next() {
		var (
			iu                           storage.InactiveUser
			create, update, lastActivity int64
		)
		if err := rows.Scan(
			&iu.ID,
			&iu.Username,
			&iu.Admin,
			&iu.Deactivated,
			&create,
			&update,
			&lastActivity,
			&iu.ModuleCount,
			&iu.TokenCount,
		); err != nil {
			return nil, mapReadErr(err)
		}
		iu.CreateTime = fromMicros(create)
		iu.UpdateTime = fromMicros(update)
		iu.LastActivity = fromMicros(lastActivity)
		out = append(out, iu)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list inactive users: %w", err)
	}
	return out, nil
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

// DeleteUser transactionally deletes the user and all dependent rows (tokens,
// user-owned modules/commits/labels, org memberships, external identities,
// device authorizations, and the owner row). It returns storage.ErrNotFound
// when userID is not an existing user and storage.ErrInUse when another owner's
// commit depends on one of the user's commits.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	return s.withTx(ctx, func(tx *Store) error {
		var exists int
		if err := tx.q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, userID).Scan(&exists); err != nil {
			return mapReadErr(err)
		}
		var inUse bool
		if err := tx.q.QueryRowContext(ctx, `SELECT EXISTS (
  SELECT 1 FROM commit_deps d
  JOIN commits dep ON dep.id = d.dep_commit_id
  JOIN commits c ON c.id = d.commit_id
  WHERE dep.owner_id = ? AND c.owner_id <> ?)`, userID, userID).Scan(&inUse); err != nil {
			return fmt.Errorf("sqlite: check user commit dependents: %w", err)
		}
		if inUse {
			return storage.ErrInUse
		}
		// Drop dep edges from this user's commits first so the RESTRICT on
		// commit_deps.dep_commit_id cannot fire on edges between commits owned
		// by this user.
		if _, err := tx.q.ExecContext(ctx,
			`DELETE FROM commit_deps WHERE commit_id IN (SELECT id FROM commits WHERE owner_id = ?)`, userID); err != nil {
			return fmt.Errorf("sqlite: delete user commit deps: %w", err)
		}
		// Deleting user-owned modules cascades commits, commit_files, labels, and label_history.
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM modules WHERE owner_id = ?`, userID); err != nil {
			if sqliteCode(err) == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
				return fmt.Errorf("%w: %v", storage.ErrInUse, err)
			}
			return fmt.Errorf("sqlite: delete user modules: %w", err)
		}
		for _, stmt := range []struct {
			name string
			sql  string
		}{
			{"tokens", `DELETE FROM tokens WHERE user_id = ?`},
			{"org_members", `DELETE FROM org_members WHERE user_id = ?`},
			{"external_identities", `DELETE FROM external_identities WHERE user_id = ?`},
			{"device_authorizations", `DELETE FROM device_authorizations WHERE user_id = ?`},
		} {
			if _, err := tx.q.ExecContext(ctx, stmt.sql, userID); err != nil {
				return fmt.Errorf("sqlite: delete user %s: %w", stmt.name, err)
			}
		}
		// Deleting users sets created_by_user_id / updated_by_user_id to NULL on
		// commits/labels/label_history in other owners' modules.
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID); err != nil {
			return fmt.Errorf("sqlite: delete user: %w", err)
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM owners WHERE id = ?`, userID); err != nil {
			if sqliteCode(err) == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
				return fmt.Errorf("%w: %v", storage.ErrInUse, err)
			}
			return fmt.Errorf("sqlite: delete user owner: %w", err)
		}
		return nil
	})
}

// UpdateOwner persists Description and UpdateTime.
func (s *Store) UpdateOwner(ctx context.Context, o storage.Owner) error {
	res, err := s.q.ExecContext(ctx,
		`UPDATE owners SET description = ?, update_time = ? WHERE id = ?`, o.Description, micros(o.UpdateTime), o.ID)
	if err != nil {
		return fmt.Errorf("sqlite: update owner: %w", err)
	}
	return requireAffected(res)
}

// DeleteOwner deletes an organization and cascades its memberships. It returns
// storage.ErrNotFound when id is not an organization and storage.ErrInUse when
// the organization still owns modules.
func (s *Store) DeleteOwner(ctx context.Context, id string) error {
	return s.withTx(ctx, func(tx *Store) error {
		var kind storage.OwnerKind
		if err := tx.q.QueryRowContext(ctx, `SELECT kind FROM owners WHERE id = ?`, id).Scan(&kind); err != nil {
			return mapReadErr(err)
		}
		if kind != storage.OwnerKindOrganization {
			return storage.ErrNotFound
		}
		var hasModules bool
		if err := tx.q.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM modules WHERE owner_id = ?)`, id).Scan(&hasModules); err != nil {
			return fmt.Errorf("sqlite: check owner modules: %w", err)
		}
		if hasModules {
			return storage.ErrInUse
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM owners WHERE id = ?`, id); err != nil {
			if sqliteCode(err) == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
				return fmt.Errorf("%w: %v", storage.ErrInUse, err)
			}
			return fmt.Errorf("sqlite: delete owner: %w", err)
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
	query := `SELECT ` + ownerColumns + ` FROM owners WHERE 1 = 1`
	var args []any
	if q.Kind != 0 {
		query += ` AND kind = ?`
		args = append(args, q.Kind)
	}
	if q.NameQuery != "" {
		query += ` AND instr(lower(name), lower(?)) > 0`
		args = append(args, q.NameQuery)
	}
	query += ` ORDER BY create_time ` + dir + `, id ` + dir + ` LIMIT ? OFFSET ?`
	args = append(args, limit+1, offset)
	rows, err := s.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", fmt.Errorf("sqlite: list owners: %w", err)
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
		return nil, "", err
	}
	next := storage.NextPageToken(limit, offset, len(out))
	if len(out) > limit {
		out = out[:limit]
	}
	return out, next, nil
}

// SetUserPasswordHash stores hash ("" clears it), bumps the user's UpdateTime,
// and revokes all existing web sessions for the user in the same transaction.
func (s *Store) SetUserPasswordHash(ctx context.Context, userID, hash string, at time.Time) error {
	return s.withTx(ctx, func(tx *Store) error {
		res, err := tx.q.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
		if err != nil {
			return fmt.Errorf("sqlite: set password hash: %w", err)
		}
		if err := requireAffected(res); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE owners SET update_time = ? WHERE id = ?`, micros(at), userID); err != nil {
			return fmt.Errorf("sqlite: set password hash owner: %w", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`DELETE FROM web_sessions WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("sqlite: revoke web sessions on password change: %w", err)
		}
		return nil
	})
}

// GetUserPasswordHash returns the stored hash, "" when unset.
func (s *Store) GetUserPasswordHash(ctx context.Context, userID string) (string, error) {
	var hash string
	if err := s.q.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, userID).Scan(&hash); err != nil {
		return "", mapReadErr(err)
	}
	return hash, nil
}
