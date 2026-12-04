package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/TabbyML/protobay/internal/storage"
)

const webhookColumns = `id, owner_id, module_id, url, secret, events, active, created_at, updated_at`

func scanWebhook(row interface{ Scan(...any) error }) (storage.Webhook, error) {
	var (
		w                storage.Webhook
		moduleID         sql.NullString
		active           int
		created, updated int64
	)
	if err := row.Scan(&w.ID, &w.OwnerID, &moduleID, &w.URL, &w.Secret, &w.Events, &active, &created, &updated); err != nil {
		return storage.Webhook{}, mapReadErr(err)
	}
	if moduleID.Valid {
		w.ModuleID = moduleID.String
	}
	w.Active = active != 0
	w.CreatedAt = fromMicros(created)
	w.UpdatedAt = fromMicros(updated)
	return w, nil
}

func (s *Store) CreateWebhook(ctx context.Context, w storage.Webhook) error {
	active := 0
	if w.Active {
		active = 1
	}
	_, err := s.q.ExecContext(ctx,
		`INSERT INTO webhooks (`+webhookColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.OwnerID, nullString(w.ModuleID), w.URL, w.Secret, w.Events, active, micros(w.CreatedAt), micros(w.UpdatedAt))
	if err != nil {
		if sqliteCode(err) == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
			return fmt.Errorf("sqlite: create webhook: %w: %v", storage.ErrNotFound, err)
		}
		return fmt.Errorf("sqlite: create webhook: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetWebhook(ctx context.Context, id string) (storage.Webhook, error) {
	return scanWebhook(s.q.QueryRowContext(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE id = ?`, id))
}

func (s *Store) ListWebhooks(ctx context.Context, ownerID, moduleID string) ([]storage.Webhook, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if moduleID != "" {
		rows, err = s.q.QueryContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = ? AND module_id = ? ORDER BY created_at, id`,
			ownerID, moduleID)
	} else {
		rows, err = s.q.QueryContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = ? ORDER BY created_at, id`,
			ownerID)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: list webhooks: %w", err)
	}
	defer rows.Close()
	var out []storage.Webhook
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) DeleteWebhook(ctx context.Context, id string) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("sqlite: delete webhook: %w", err)
	}
	return requireAffected(res)
}

func (s *Store) ListMatchingWebhooks(ctx context.Context, ownerID, moduleID, event string) ([]storage.Webhook, error) {
	if event == "" {
		return nil, nil
	}
	var (
		rows *sql.Rows
		err  error
	)
	if moduleID != "" {
		rows, err = s.q.QueryContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = ? AND active = 1 AND (module_id IS NULL OR module_id = ?) ORDER BY created_at, id`,
			ownerID, moduleID)
	} else {
		rows, err = s.q.QueryContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = ? AND active = 1 AND module_id IS NULL ORDER BY created_at, id`,
			ownerID)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: list matching webhooks: %w", err)
	}
	defer rows.Close()
	var out []storage.Webhook
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		if storage.WebhookHasEvent(w.Events, event) {
			out = append(out, w)
		}
	}
	return out, rows.Err()
}
