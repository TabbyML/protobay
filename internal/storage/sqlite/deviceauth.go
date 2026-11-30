package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

const deviceAuthorizationColumns = `id, device_code_hash, user_code, client_id, client_name, status, user_id,
  create_time, expire_time, last_poll_time`

func scanDeviceAuthorization(row interface{ Scan(...any) error }) (storage.DeviceAuthorization, error) {
	var (
		d              storage.DeviceAuthorization
		userID         sql.NullString
		create, expire int64
		lastPoll       sql.NullInt64
	)
	if err := row.Scan(&d.ID, &d.DeviceCodeHash, &d.UserCode, &d.ClientID, &d.ClientName, &d.Status, &userID,
		&create, &expire, &lastPoll); err != nil {
		return storage.DeviceAuthorization{}, mapReadErr(err)
	}
	d.UserID = userID.String
	d.CreateTime = fromMicros(create)
	d.ExpireTime = fromMicros(expire)
	d.LastPollTime = fromNullMicros(lastPoll)
	return d, nil
}

// CreateDeviceAuthorization inserts d; a user_code or device_code_hash clash
// returns storage.ErrAlreadyExists.
func (s *Store) CreateDeviceAuthorization(ctx context.Context, d storage.DeviceAuthorization) error {
	_, err := s.q.ExecContext(ctx,
		`INSERT INTO device_authorizations (`+deviceAuthorizationColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.DeviceCodeHash, d.UserCode, d.ClientID, d.ClientName, d.Status, nullString(d.UserID),
		micros(d.CreateTime), micros(d.ExpireTime), nullMicros(d.LastPollTime))
	if err != nil {
		return fmt.Errorf("sqlite: create device authorization: %w", mapWriteErr(err))
	}
	return nil
}

func (s *Store) GetDeviceAuthorizationByDeviceCodeHash(ctx context.Context, hash []byte) (storage.DeviceAuthorization, error) {
	return scanDeviceAuthorization(s.q.QueryRowContext(ctx,
		`SELECT `+deviceAuthorizationColumns+` FROM device_authorizations WHERE device_code_hash = ?`, hash))
}

func (s *Store) GetDeviceAuthorizationByUserCode(ctx context.Context, userCode string) (storage.DeviceAuthorization, error) {
	return scanDeviceAuthorization(s.q.QueryRowContext(ctx,
		`SELECT `+deviceAuthorizationColumns+` FROM device_authorizations WHERE user_code = ?`, userCode))
}

// UpdateDeviceAuthorization persists Status, UserID and LastPollTime.
func (s *Store) UpdateDeviceAuthorization(ctx context.Context, d storage.DeviceAuthorization) error {
	res, err := s.q.ExecContext(ctx,
		`UPDATE device_authorizations SET status = ?, user_id = ?, last_poll_time = ? WHERE id = ?`,
		d.Status, nullString(d.UserID), nullMicros(d.LastPollTime), d.ID)
	if err != nil {
		return fmt.Errorf("sqlite: update device authorization: %w", err)
	}
	return requireAffected(res)
}

// DeleteExpiredDeviceAuthorizations deletes rows whose expire_time is before the given time.
func (s *Store) DeleteExpiredDeviceAuthorizations(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.q.ExecContext(ctx, `DELETE FROM device_authorizations WHERE expire_time < ?`, micros(before))
	if err != nil {
		return 0, fmt.Errorf("sqlite: delete expired device authorizations: %w", err)
	}
	return res.RowsAffected()
}
