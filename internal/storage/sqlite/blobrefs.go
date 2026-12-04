package sqlite

import (
	"context"
	"fmt"
)

// ScanBlobReferences streams every distinct referenced blob digest: each
// commit file digest, the synthesized v1 buf.yaml and buf.lock digests, and
// each cached external commit file digest. It runs on the connection pool,
// never inside a write transaction, so it cannot block concurrent writers.
func (s *Store) ScanBlobReferences(ctx context.Context, fn func(digest []byte) error) error {
	rows, err := s.q.QueryContext(ctx, `
SELECT digest FROM commit_files
UNION
SELECT v1_buf_yaml_digest FROM commits
UNION
SELECT v1_buf_lock_digest FROM commits WHERE v1_buf_lock_digest IS NOT NULL
UNION
SELECT digest FROM external_commit_files`)
	if err != nil {
		return fmt.Errorf("sqlite: scan blob references: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var digest []byte
		if err := rows.Scan(&digest); err != nil {
			return fmt.Errorf("sqlite: scan blob references: %w", err)
		}
		if err := fn(digest); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite: scan blob references: %w", err)
	}
	return nil
}
