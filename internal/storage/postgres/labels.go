package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/TabbyML/protobay/internal/storage"
)

const labelColumns = `id, owner_id, module_id, name, commit_id, updated_by_user_id, create_time, update_time, archive_time`

func scanLabel(row interface{ Scan(...any) error }) (storage.Label, error) {
	var (
		l              storage.Label
		updatedBy      *string
		create, update int64
		archive        *int64
	)
	if err := row.Scan(&l.ID, &l.OwnerID, &l.ModuleID, &l.Name, &l.CommitID, &updatedBy,
		&create, &update, &archive); err != nil {
		return storage.Label{}, mapReadErr(err)
	}
	l.UpdatedByUserID = fromNullString(updatedBy)
	l.CreateTime = fromMicros(create)
	l.UpdateTime = fromMicros(update)
	l.ArchiveTime = fromNullMicros(archive)
	return l, nil
}

func (s *Store) GetLabelByID(ctx context.Context, id string) (storage.Label, error) {
	return scanLabel(s.q.QueryRow(ctx, `SELECT `+labelColumns+` FROM labels WHERE id = $1`, id))
}

func (s *Store) GetLabelByName(ctx context.Context, moduleID, name string) (storage.Label, error) {
	return scanLabel(s.q.QueryRow(ctx,
		`SELECT `+labelColumns+` FROM labels WHERE module_id = $1 AND name = $2`, moduleID, name))
}

// ListLabels pages a module's labels ordered by q.OrderBy (default create_time;
// ties broken by id). Archived labels are excluded unless IncludeArchived is set.
func (s *Store) ListLabels(ctx context.Context, q storage.ListLabelsQuery) ([]storage.Label, string, error) {
	limit, offset, err := storage.PageBounds(q.Page)
	if err != nil {
		return nil, "", err
	}
	var orderCol string
	switch q.OrderBy {
	case storage.LabelOrderByCreateTime:
		orderCol = "create_time"
	case storage.LabelOrderByUpdateTime:
		orderCol = "update_time"
	default:
		return nil, "", fmt.Errorf("postgres: list labels: unsupported order_by %d", q.OrderBy)
	}
	dir := orderDir(q.Desc)
	var a args
	query := `SELECT ` + labelColumns + ` FROM labels WHERE module_id = ` + a.add(q.ModuleID)
	if q.CommitID != "" {
		query += ` AND commit_id = ` + a.add(q.CommitID)
	}
	if !q.IncludeArchived {
		query += ` AND archive_time IS NULL`
	}
	query += ` ORDER BY ` + orderCol + ` ` + dir + `, id ` + dir +
		` LIMIT ` + a.add(limit+1) + ` OFFSET ` + a.add(offset)
	rows, err := s.q.Query(ctx, query, a...)
	if err != nil {
		return nil, "", fmt.Errorf("postgres: list labels: %w", err)
	}
	defer rows.Close()
	var out []storage.Label
	for rows.Next() {
		l, err := scanLabel(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("postgres: list labels: %w", err)
	}
	next := storage.NextPageToken(limit, offset, len(out))
	if len(out) > limit {
		out = out[:limit]
	}
	return out, next, nil
}

// UpsertLabel creates the label or moves it to commitID, clearing archive_time.
// A label_history row is appended only when the label is created or its commit
// changes. It runs under the global write lock, so the read-then-write is race free.
func (s *Store) UpsertLabel(ctx context.Context, moduleID, name, commitID, userID string, at time.Time) (storage.Label, error) {
	var out storage.Label
	err := s.withTx(ctx, func(tx *Store) error {
		existing, err := tx.GetLabelByName(ctx, moduleID, name)
		switch {
		case errors.Is(err, storage.ErrNotFound):
			var ownerID string
			if err := tx.q.QueryRow(ctx,
				`SELECT owner_id FROM modules WHERE id = $1`, moduleID).Scan(&ownerID); err != nil {
				return mapReadErr(err)
			}
			id := storage.NewID()
			if _, err := tx.q.Exec(ctx,
				`INSERT INTO labels (`+labelColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)`,
				id, ownerID, moduleID, name, commitID, nullString(userID), micros(at), micros(at)); err != nil {
				return fmt.Errorf("postgres: create label: %w", mapWriteErr(err))
			}
			if err := tx.appendLabelHistory(ctx, id, commitID, userID, at); err != nil {
				return err
			}
			out, err = tx.GetLabelByID(ctx, id)
			return err
		case err != nil:
			return err
		case existing.CommitID != commitID:
			if _, err := tx.q.Exec(ctx,
				`UPDATE labels SET commit_id = $1, updated_by_user_id = $2, update_time = $3, archive_time = NULL
WHERE id = $4`, commitID, nullString(userID), micros(at), existing.ID); err != nil {
				return fmt.Errorf("postgres: move label: %w", mapWriteErr(err))
			}
			if err := tx.appendLabelHistory(ctx, existing.ID, commitID, userID, at); err != nil {
				return err
			}
		case existing.ArchiveTime != nil:
			if _, err := tx.q.Exec(ctx,
				`UPDATE labels SET update_time = $1, archive_time = NULL WHERE id = $2`,
				micros(at), existing.ID); err != nil {
				return fmt.Errorf("postgres: unarchive label: %w", err)
			}
		}
		out, err = tx.GetLabelByID(ctx, existing.ID)
		return err
	})
	if err != nil {
		return storage.Label{}, err
	}
	return out, nil
}

func (s *Store) appendLabelHistory(ctx context.Context, labelID, commitID, userID string, at time.Time) error {
	if _, err := s.q.Exec(ctx,
		`INSERT INTO label_history (label_id, commit_id, updated_by_user_id, create_time) VALUES ($1, $2, $3, $4)`,
		labelID, commitID, nullString(userID), micros(at)); err != nil {
		return fmt.Errorf("postgres: append label history: %w", mapWriteErr(err))
	}
	return nil
}

// SetLabelArchived archives (archive_time = at) or unarchives the label and sets update_time.
// Archiving an already archived label keeps its original archive_time.
func (s *Store) SetLabelArchived(ctx context.Context, id string, archived bool, at time.Time) (storage.Label, error) {
	var out storage.Label
	err := s.withTx(ctx, func(tx *Store) error {
		var (
			tag pgconn.CommandTag
			err error
		)
		if archived {
			tag, err = tx.q.Exec(ctx,
				`UPDATE labels SET archive_time = COALESCE(archive_time, $1), update_time = $1 WHERE id = $2`,
				micros(at), id)
		} else {
			tag, err = tx.q.Exec(ctx,
				`UPDATE labels SET archive_time = NULL, update_time = $1 WHERE id = $2`, micros(at), id)
		}
		if err != nil {
			return fmt.Errorf("postgres: set label archived: %w", err)
		}
		if err := requireAffected(tag); err != nil {
			return err
		}
		out, err = tx.GetLabelByID(ctx, id)
		return err
	})
	if err != nil {
		return storage.Label{}, err
	}
	return out, nil
}

// ListLabelHistory pages a label's history in insertion order (or reverse when desc).
func (s *Store) ListLabelHistory(ctx context.Context, labelID string, page storage.Page, desc bool) ([]storage.LabelHistoryEntry, string, error) {
	limit, offset, err := storage.PageBounds(page)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.q.Query(ctx,
		`SELECT label_id, commit_id, updated_by_user_id, create_time FROM label_history
WHERE label_id = $1 ORDER BY id `+orderDir(desc)+` LIMIT $2 OFFSET $3`, labelID, limit+1, offset)
	if err != nil {
		return nil, "", fmt.Errorf("postgres: list label history: %w", err)
	}
	defer rows.Close()
	var out []storage.LabelHistoryEntry
	for rows.Next() {
		var (
			e         storage.LabelHistoryEntry
			updatedBy *string
			create    int64
		)
		if err := rows.Scan(&e.LabelID, &e.CommitID, &updatedBy, &create); err != nil {
			return nil, "", err
		}
		e.UpdatedByUserID = fromNullString(updatedBy)
		e.CreateTime = fromMicros(create)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("postgres: list label history: %w", err)
	}
	next := storage.NextPageToken(limit, offset, len(out))
	if len(out) > limit {
		out = out[:limit]
	}
	return out, next, nil
}
