package postgres

import (
	"context"
	"fmt"

	"github.com/icycodes/protobay/internal/storage"
)

const externalCommitColumns = `registry, commit_id, owner_id, module_id, owner_name, module_name, b5_digest, create_time, fetched_at`

func scanExternalCommit(row interface{ Scan(...any) error }) (storage.ExternalCommit, error) {
	var (
		c             storage.ExternalCommit
		create, fetch int64
	)
	if err := row.Scan(&c.Registry, &c.CommitID, &c.OwnerID, &c.ModuleID, &c.OwnerName, &c.ModuleName, &c.B5Digest, &create, &fetch); err != nil {
		return storage.ExternalCommit{}, mapReadErr(err)
	}
	c.CreateTime = fromMicros(create)
	c.FetchedAt = fromMicros(fetch)
	return c, nil
}

// PutExternalCommit stores an external commit, its files, and its external
// dependencies atomically. Re-inserting an existing (registry, commit_id) is a
// no-op and preserves the original snapshot.
func (s *Store) PutExternalCommit(ctx context.Context, c storage.ExternalCommit, files []storage.ExternalCommitFile, deps []storage.ExternalDep) error {
	return s.withTx(ctx, func(tx *Store) error {
		tag, err := tx.q.Exec(ctx,
			`INSERT INTO external_commits (`+externalCommitColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (registry, commit_id) DO NOTHING`,
			c.Registry, c.CommitID, c.OwnerID, c.ModuleID, c.OwnerName, c.ModuleName, c.B5Digest, micros(c.CreateTime), micros(c.FetchedAt))
		if err != nil {
			return fmt.Errorf("postgres: put external commit: %w", mapWriteErr(err))
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		for _, f := range files {
			if _, err := tx.q.Exec(ctx,
				`INSERT INTO external_commit_files (registry, commit_id, path, file_type, digest, size)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (registry, commit_id, path) DO NOTHING`,
				c.Registry, c.CommitID, f.Path, f.Type, f.Digest, f.Size); err != nil {
				return fmt.Errorf("postgres: put external commit file %s: %w", f.Path, mapWriteErr(err))
			}
		}
		for _, d := range deps {
			if _, err := tx.q.Exec(ctx,
				`INSERT INTO external_commit_deps (registry, commit_id, dep_registry, dep_commit_id, direct)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (registry, commit_id, dep_registry, dep_commit_id) DO NOTHING`,
				c.Registry, c.CommitID, d.Registry, d.CommitID, d.Direct); err != nil {
				return fmt.Errorf("postgres: put external commit dep %s/%s: %w", d.Registry, d.CommitID, mapWriteErr(err))
			}
		}
		return nil
	})
}

// GetExternalCommit returns the cached external commit, its files sorted by
// path, and its external dependencies sorted by (registry, commit_id).
func (s *Store) GetExternalCommit(ctx context.Context, registry, commitID string) (storage.ExternalCommit, []storage.ExternalCommitFile, []storage.ExternalDep, error) {
	c, err := scanExternalCommit(s.q.QueryRow(ctx,
		`SELECT `+externalCommitColumns+` FROM external_commits WHERE registry = $1 AND commit_id = $2`,
		registry, commitID))
	if err != nil {
		return storage.ExternalCommit{}, nil, nil, err
	}

	// Sort bytewise (COLLATE "C") to match SQLite's BINARY ordering.
	fileRows, err := s.q.Query(ctx,
		`SELECT path, file_type, digest, size FROM external_commit_files WHERE registry = $1 AND commit_id = $2 ORDER BY path COLLATE "C"`,
		registry, commitID)
	if err != nil {
		return storage.ExternalCommit{}, nil, nil, fmt.Errorf("postgres: get external commit files: %w", err)
	}
	var files []storage.ExternalCommitFile
	for fileRows.Next() {
		var f storage.ExternalCommitFile
		if err := fileRows.Scan(&f.Path, &f.Type, &f.Digest, &f.Size); err != nil {
			fileRows.Close()
			return storage.ExternalCommit{}, nil, nil, err
		}
		files = append(files, f)
	}
	fileRows.Close()
	if err := fileRows.Err(); err != nil {
		return storage.ExternalCommit{}, nil, nil, fmt.Errorf("postgres: get external commit files: %w", err)
	}

	depRows, err := s.q.Query(ctx,
		`SELECT dep_registry, dep_commit_id, direct FROM external_commit_deps WHERE registry = $1 AND commit_id = $2 ORDER BY dep_registry COLLATE "C", dep_commit_id COLLATE "C"`,
		registry, commitID)
	if err != nil {
		return storage.ExternalCommit{}, nil, nil, fmt.Errorf("postgres: get external commit deps: %w", err)
	}
	var deps []storage.ExternalDep
	for depRows.Next() {
		var d storage.ExternalDep
		if err := depRows.Scan(&d.Registry, &d.CommitID, &d.Direct); err != nil {
			depRows.Close()
			return storage.ExternalCommit{}, nil, nil, err
		}
		deps = append(deps, d)
	}
	depRows.Close()
	if err := depRows.Err(); err != nil {
		return storage.ExternalCommit{}, nil, nil, fmt.Errorf("postgres: get external commit deps: %w", err)
	}
	return c, files, deps, nil
}

// PutCommitExternalDeps records the external dependencies of commitID
// atomically. Returns storage.ErrNotFound if commitID or any referenced
// external commit does not exist.
func (s *Store) PutCommitExternalDeps(ctx context.Context, commitID string, deps []storage.ExternalDep) error {
	if len(deps) == 0 {
		return nil
	}
	return s.withTx(ctx, func(tx *Store) error {
		for _, d := range deps {
			if _, err := tx.q.Exec(ctx,
				`INSERT INTO commit_external_deps (commit_id, dep_registry, dep_commit_id, direct)
VALUES ($1, $2, $3, $4)
ON CONFLICT (commit_id, dep_registry, dep_commit_id) DO NOTHING`,
				commitID, d.Registry, d.CommitID, d.Direct); err != nil {
				return fmt.Errorf("postgres: put commit external dep %s/%s: %w", d.Registry, d.CommitID, mapWriteErr(err))
			}
		}
		return nil
	})
}

// ListCommitExternalDeps returns the external dependencies of commitID ordered
// by (dep_registry, dep_commit_id).
func (s *Store) ListCommitExternalDeps(ctx context.Context, commitID string) ([]storage.ExternalDep, error) {
	rows, err := s.q.Query(ctx,
		`SELECT dep_registry, dep_commit_id, direct FROM commit_external_deps WHERE commit_id = $1 ORDER BY dep_registry COLLATE "C", dep_commit_id COLLATE "C"`,
		commitID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list commit external deps: %w", err)
	}
	defer rows.Close()
	var out []storage.ExternalDep
	for rows.Next() {
		var d storage.ExternalDep
		if err := rows.Scan(&d.Registry, &d.CommitID, &d.Direct); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: list commit external deps: %w", err)
	}
	return out, nil
}
