package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/icycodes/protobay/internal/storage"
)

const commitColumns = `id, owner_id, module_id, b5_digest, b4_digest, v1_buf_yaml_digest, v1_buf_lock_digest,
  created_by_user_id, source_control_url, create_time`

func scanCommit(row interface{ Scan(...any) error }) (storage.Commit, error) {
	var (
		c         storage.Commit
		createdBy *string
		create    int64
	)
	if err := row.Scan(&c.ID, &c.OwnerID, &c.ModuleID, &c.B5Digest, &c.B4Digest, &c.V1BufYAMLDigest,
		&c.V1BufLockDigest, &createdBy, &c.SourceControlURL, &create); err != nil {
		return storage.Commit{}, mapReadErr(err)
	}
	c.CreatedByUserID = fromNullString(createdBy)
	c.CreateTime = fromMicros(create)
	return c, nil
}

// CreateCommit writes the commit, its files and its deps atomically.
// A duplicate (module, b5 digest) returns storage.ErrAlreadyExists.
func (s *Store) CreateCommit(ctx context.Context, c storage.Commit) error {
	return s.withTx(ctx, func(tx *Store) error {
		if _, err := tx.q.Exec(ctx,
			`INSERT INTO commits (`+commitColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			c.ID, c.OwnerID, c.ModuleID, c.B5Digest, c.B4Digest, c.V1BufYAMLDigest, c.V1BufLockDigest,
			nullString(c.CreatedByUserID), c.SourceControlURL, micros(c.CreateTime)); err != nil {
			return fmt.Errorf("postgres: create commit: %w", mapWriteErr(err))
		}
		for _, f := range c.Files {
			if _, err := tx.q.Exec(ctx,
				`INSERT INTO commit_files (commit_id, path, file_type, digest, size_bytes) VALUES ($1, $2, $3, $4, $5)`,
				c.ID, f.Path, f.Type, f.Digest, f.SizeBytes); err != nil {
				return fmt.Errorf("postgres: create commit file %s: %w", f.Path, mapWriteErr(err))
			}
		}
		for _, d := range c.Deps {
			if _, err := tx.q.Exec(ctx,
				`INSERT INTO commit_deps (commit_id, dep_commit_id, direct) VALUES ($1, $2, $3)`,
				c.ID, d.CommitID, d.Direct); err != nil {
				return fmt.Errorf("postgres: create commit dep %s: %w", d.CommitID, mapWriteErr(err))
			}
		}
		return nil
	})
}

// GetCommit returns the commit with Files (sorted by path) and Deps (sorted by commit id).
func (s *Store) GetCommit(ctx context.Context, id string) (storage.Commit, error) {
	c, err := scanCommit(s.q.QueryRow(ctx, `SELECT `+commitColumns+` FROM commits WHERE id = $1`, id))
	if err != nil {
		return storage.Commit{}, err
	}
	return s.populateCommit(ctx, c)
}

// GetCommitByDigest returns the module's commit with the given B5 digest, with Files and Deps.
func (s *Store) GetCommitByDigest(ctx context.Context, moduleID string, b5 []byte) (storage.Commit, error) {
	c, err := scanCommit(s.q.QueryRow(ctx,
		`SELECT `+commitColumns+` FROM commits WHERE module_id = $1 AND b5_digest = $2`, moduleID, b5))
	if err != nil {
		return storage.Commit{}, err
	}
	return s.populateCommit(ctx, c)
}

func (s *Store) populateCommit(ctx context.Context, c storage.Commit) (storage.Commit, error) {
	// Paths sort bytewise (COLLATE "C") to match SQLite's BINARY ordering.
	files, err := s.q.Query(ctx,
		`SELECT path, file_type, digest, size_bytes FROM commit_files WHERE commit_id = $1 ORDER BY path COLLATE "C"`, c.ID)
	if err != nil {
		return storage.Commit{}, fmt.Errorf("postgres: get commit files: %w", err)
	}
	for files.Next() {
		var f storage.CommitFile
		if err := files.Scan(&f.Path, &f.Type, &f.Digest, &f.SizeBytes); err != nil {
			files.Close()
			return storage.Commit{}, err
		}
		c.Files = append(c.Files, f)
	}
	files.Close()
	if err := files.Err(); err != nil {
		return storage.Commit{}, fmt.Errorf("postgres: get commit files: %w", err)
	}

	deps, err := s.q.Query(ctx,
		`SELECT dep_commit_id, direct FROM commit_deps WHERE commit_id = $1 ORDER BY dep_commit_id COLLATE "C"`, c.ID)
	if err != nil {
		return storage.Commit{}, fmt.Errorf("postgres: get commit deps: %w", err)
	}
	for deps.Next() {
		var d storage.CommitDep
		if err := deps.Scan(&d.CommitID, &d.Direct); err != nil {
			deps.Close()
			return storage.Commit{}, err
		}
		c.Deps = append(c.Deps, d)
	}
	deps.Close()
	if err := deps.Err(); err != nil {
		return storage.Commit{}, fmt.Errorf("postgres: get commit deps: %w", err)
	}
	return c, nil
}

// ListCommits pages a module's commits ordered by create_time (ties broken by id).
// Files and Deps are not populated.
func (s *Store) ListCommits(ctx context.Context, q storage.ListCommitsQuery) ([]storage.Commit, string, error) {
	limit, offset, err := storage.PageBounds(q.Page)
	if err != nil {
		return nil, "", err
	}
	dir := orderDir(q.Desc)
	var a args
	query := `SELECT ` + commitColumns + ` FROM commits WHERE module_id = ` + a.add(q.ModuleID)
	if q.IDQuery != "" {
		query += ` AND starts_with(id, ` + a.add(strings.ToLower(q.IDQuery)) + `)`
	}
	query += ` ORDER BY create_time ` + dir + `, id ` + dir +
		` LIMIT ` + a.add(limit+1) + ` OFFSET ` + a.add(offset)
	rows, err := s.q.Query(ctx, query, a...)
	if err != nil {
		return nil, "", fmt.Errorf("postgres: list commits: %w", err)
	}
	defer rows.Close()
	var out []storage.Commit
	for rows.Next() {
		c, err := scanCommit(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("postgres: list commits: %w", err)
	}
	next := storage.NextPageToken(limit, offset, len(out))
	if len(out) > limit {
		out = out[:limit]
	}
	return out, next, nil
}
