package sqlite

import (
	"context"
	"fmt"
	"strings"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/icycodes/protobay/internal/storage"
)

const moduleColumns = `id, owner_id, name, visibility, state, description, url, default_label_name, create_time, update_time`

func scanModule(row interface{ Scan(...any) error }) (storage.Module, error) {
	var (
		m              storage.Module
		create, update int64
	)
	if err := row.Scan(&m.ID, &m.OwnerID, &m.Name, &m.Visibility, &m.State, &m.Description, &m.URL,
		&m.DefaultLabelName, &create, &update); err != nil {
		return storage.Module{}, mapReadErr(err)
	}
	m.CreateTime = fromMicros(create)
	m.UpdateTime = fromMicros(update)
	return m, nil
}

// CreateModule inserts a module; (owner, name) is unique case-insensitively.
// Empty State and DefaultLabelName take the schema defaults (active, "main").
func (s *Store) CreateModule(ctx context.Context, m storage.Module) error {
	if m.State == 0 {
		m.State = storage.ModuleStateActive
	}
	if m.DefaultLabelName == "" {
		m.DefaultLabelName = "main"
	}
	_, err := s.q.ExecContext(ctx,
		`INSERT INTO modules (`+moduleColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.OwnerID, m.Name, m.Visibility, m.State, m.Description, m.URL, m.DefaultLabelName,
		micros(m.CreateTime), micros(m.UpdateTime))
	if err != nil {
		return fmt.Errorf("sqlite: create module: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetModuleByID(ctx context.Context, id string) (storage.Module, error) {
	return scanModule(s.q.QueryRowContext(ctx, `SELECT `+moduleColumns+` FROM modules WHERE id = ?`, id))
}

func (s *Store) GetModuleByName(ctx context.Context, ownerID, name string) (storage.Module, error) {
	return scanModule(s.q.QueryRowContext(ctx,
		`SELECT `+moduleColumns+` FROM modules WHERE owner_id = ? AND name = ?`, ownerID, name))
}

// ListModules pages modules ordered by create_time (ties broken by id).
func (s *Store) ListModules(ctx context.Context, q storage.ListModulesQuery) ([]storage.Module, string, error) {
	limit, offset, err := storage.PageBounds(q.Page)
	if err != nil {
		return nil, "", err
	}
	dir := orderDir(q.Desc)
	query := `SELECT ` + moduleColumns + ` FROM modules`
	var args []any
	if q.OwnerID != "" {
		query += ` WHERE owner_id = ?`
		args = append(args, q.OwnerID)
	}
	query += ` ORDER BY create_time ` + dir + `, id ` + dir + ` LIMIT ? OFFSET ?`
	args = append(args, limit+1, offset)
	rows, err := s.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", fmt.Errorf("sqlite: list modules: %w", err)
	}
	defer rows.Close()
	var out []storage.Module
	for rows.Next() {
		m, err := scanModule(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, m)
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

// SearchModules returns modules matching query case-insensitively on owner name,
// module name, "owner/module", or description, ordered by lower(owner), lower(module), id.
func (s *Store) SearchModules(ctx context.Context, query string, limit int) ([]storage.ModuleSearchResult, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = storage.DefaultPageSize
	}
	if limit > storage.MaxPageSize {
		limit = storage.MaxPageSize
	}
	pattern := "%" + storage.EscapeLike(strings.ToLower(q)) + "%"
	const sqlQuery = `SELECT m.id, m.owner_id, m.name, m.visibility, m.state, m.description, m.url,
  m.default_label_name, m.create_time, m.update_time, o.name
FROM modules m
JOIN owners o ON o.id = m.owner_id
WHERE lower(o.name) LIKE ? ESCAPE '\'
   OR lower(m.name) LIKE ? ESCAPE '\'
   OR lower(m.description) LIKE ? ESCAPE '\'
   OR lower(o.name || '/' || m.name) LIKE ? ESCAPE '\'
ORDER BY lower(o.name) ASC, lower(m.name) ASC, m.id ASC
LIMIT ?`
	rows, err := s.q.QueryContext(ctx, sqlQuery, pattern, pattern, pattern, pattern, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlite: search modules: %w", err)
	}
	defer rows.Close()
	var out []storage.ModuleSearchResult
	for rows.Next() {
		var (
			res            storage.ModuleSearchResult
			create, update int64
		)
		if err := rows.Scan(
			&res.ID, &res.OwnerID, &res.Name, &res.Visibility, &res.State,
			&res.Description, &res.URL, &res.DefaultLabelName, &create, &update,
			&res.OwnerName,
		); err != nil {
			return nil, mapReadErr(err)
		}
		res.CreateTime = fromMicros(create)
		res.UpdateTime = fromMicros(update)
		out = append(out, res)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: search modules: %w", err)
	}
	return out, nil
}

// UpdateModule persists Name, Visibility, State, Description, URL, DefaultLabelName and UpdateTime.
func (s *Store) UpdateModule(ctx context.Context, m storage.Module) error {
	res, err := s.q.ExecContext(ctx,
		`UPDATE modules SET name = ?, visibility = ?, state = ?, description = ?, url = ?,
  default_label_name = ?, update_time = ? WHERE id = ?`,
		m.Name, m.Visibility, m.State, m.Description, m.URL, m.DefaultLabelName, micros(m.UpdateTime), m.ID)
	if err != nil {
		return fmt.Errorf("sqlite: update module: %w", mapWriteErr(err))
	}
	return requireAffected(res)
}

// DeleteModule deletes the module and cascades its commits, files, deps and labels.
// It returns storage.ErrInUse when another module's commit depends on one of its commits.
func (s *Store) DeleteModule(ctx context.Context, id string) error {
	return s.withTx(ctx, func(tx *Store) error {
		var inUse bool
		if err := tx.q.QueryRowContext(ctx, `SELECT EXISTS (
  SELECT 1 FROM commit_deps d
  JOIN commits dep ON dep.id = d.dep_commit_id
  JOIN commits c ON c.id = d.commit_id
  WHERE dep.module_id = ? AND c.module_id <> ?)`, id, id).Scan(&inUse); err != nil {
			return fmt.Errorf("sqlite: check module dependents: %w", err)
		}
		if inUse {
			return storage.ErrInUse
		}
		// Drop the module's own dep edges first so the RESTRICT on
		// commit_deps.dep_commit_id cannot fire on edges inside this module.
		if _, err := tx.q.ExecContext(ctx,
			`DELETE FROM commit_deps WHERE commit_id IN (SELECT id FROM commits WHERE module_id = ?)`, id); err != nil {
			return fmt.Errorf("sqlite: delete module deps: %w", err)
		}
		res, err := tx.q.ExecContext(ctx, `DELETE FROM modules WHERE id = ?`, id)
		if err != nil {
			if sqliteCode(err) == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
				return fmt.Errorf("%w: %v", storage.ErrInUse, err)
			}
			return fmt.Errorf("sqlite: delete module: %w", err)
		}
		return requireAffected(res)
	})
}

// CountModulesByOwner returns the number of modules owned by ownerID.
func (s *Store) CountModulesByOwner(ctx context.Context, ownerID string) (int, error) {
	var count int
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM modules WHERE owner_id = ?`, ownerID).Scan(&count); err != nil {
		return 0, fmt.Errorf("sqlite: count modules by owner: %w", err)
	}
	return count, nil
}

// SumStoredBytesByOwner sums commit_files.size_bytes across distinct file
// digests referenced by commits of modules owned by ownerID. Grouping by
// digest reflects content-addressed deduplication; MAX(size_bytes) picks the
// recorded size for each digest (preferring non-zero over any legacy 0 default).
// Synthesized v1 buf.yaml/buf.lock blobs are excluded. Returns 0 when empty.
func (s *Store) SumStoredBytesByOwner(ctx context.Context, ownerID string) (int64, error) {
	var total int64
	err := s.q.QueryRowContext(ctx, `
SELECT COALESCE(SUM(size_bytes), 0)
FROM (
  SELECT cf.digest, MAX(cf.size_bytes) AS size_bytes
  FROM commit_files cf
  JOIN commits c ON c.id = cf.commit_id
  JOIN modules m ON m.id = c.module_id
  WHERE m.owner_id = ?
  GROUP BY cf.digest
)`, ownerID).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("sqlite: sum stored bytes by owner: %w", err)
	}
	return total, nil
}
