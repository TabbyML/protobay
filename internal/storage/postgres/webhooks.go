package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/TabbyML/protobay/internal/storage"
)

const webhookColumns = `id, owner_id, module_id, url, secret, events, active, created_at, updated_at`

func scanWebhook(row interface{ Scan(...any) error }) (storage.Webhook, error) {
	var (
		w                storage.Webhook
		moduleID         *string
		created, updated int64
	)
	if err := row.Scan(&w.ID, &w.OwnerID, &moduleID, &w.URL, &w.Secret, &w.Events, &w.Active, &created, &updated); err != nil {
		return storage.Webhook{}, mapReadErr(err)
	}
	w.ModuleID = fromNullString(moduleID)
	w.CreatedAt = fromMicros(created)
	w.UpdatedAt = fromMicros(updated)
	return w, nil
}

func (s *Store) CreateWebhook(ctx context.Context, w storage.Webhook) error {
	_, err := s.q.Exec(ctx,
		`INSERT INTO webhooks (`+webhookColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		w.ID, w.OwnerID, nullString(w.ModuleID), w.URL, w.Secret, w.Events, w.Active, micros(w.CreatedAt), micros(w.UpdatedAt))
	if err != nil {
		return fmt.Errorf("postgres: create webhook: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetWebhook(ctx context.Context, id string) (storage.Webhook, error) {
	return scanWebhook(s.q.QueryRow(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE id = $1`, id))
}

func (s *Store) ListWebhooks(ctx context.Context, ownerID, moduleID string) ([]storage.Webhook, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if moduleID != "" {
		rows, err = s.q.Query(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = $1 AND module_id = $2 ORDER BY created_at, id`,
			ownerID, moduleID)
	} else {
		rows, err = s.q.Query(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = $1 ORDER BY created_at, id`,
			ownerID)
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: list webhooks: %w", err)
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
	tag, err := s.q.Exec(ctx, `DELETE FROM webhooks WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("postgres: delete webhook: %w", err)
	}
	return requireAffected(tag)
}

func (s *Store) ListMatchingWebhooks(ctx context.Context, ownerID, moduleID, event string) ([]storage.Webhook, error) {
	if event == "" {
		return nil, nil
	}
	var (
		rows pgx.Rows
		err  error
	)
	if moduleID != "" {
		rows, err = s.q.Query(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = $1 AND active = TRUE AND (module_id IS NULL OR module_id = $2) ORDER BY created_at, id`,
			ownerID, moduleID)
	} else {
		rows, err = s.q.Query(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE owner_id = $1 AND active = TRUE AND module_id IS NULL ORDER BY created_at, id`,
			ownerID)
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: list matching webhooks: %w", err)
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
