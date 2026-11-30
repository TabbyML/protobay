package sqlite

import (
	"context"
	"fmt"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

const orgMemberColumns = `org_id, user_id, role, create_time, update_time`

func scanOrgMember(row interface{ Scan(...any) error }) (storage.OrgMember, error) {
	var (
		m              storage.OrgMember
		create, update int64
	)
	if err := row.Scan(&m.OrgID, &m.UserID, &m.Role, &create, &update); err != nil {
		return storage.OrgMember{}, mapReadErr(err)
	}
	m.CreateTime = fromMicros(create)
	m.UpdateTime = fromMicros(update)
	return m, nil
}

// PutOrgMember inserts a membership or updates Role and UpdateTime of an existing one.
// The organization and user checks run in the same statement; storage.ErrNotFound is
// returned when OrgID is not an organization or UserID is not a user.
func (s *Store) PutOrgMember(ctx context.Context, m storage.OrgMember) error {
	res, err := s.q.ExecContext(ctx, `INSERT INTO org_members (`+orgMemberColumns+`)
SELECT ?, ?, ?, ?, ?
WHERE EXISTS (SELECT 1 FROM owners WHERE id = ? AND kind = ?)
  AND EXISTS (SELECT 1 FROM users WHERE id = ?)
ON CONFLICT (org_id, user_id) DO UPDATE SET role = excluded.role, update_time = excluded.update_time`,
		m.OrgID, m.UserID, m.Role, micros(m.CreateTime), micros(m.UpdateTime),
		m.OrgID, storage.OwnerKindOrganization, m.UserID)
	if err != nil {
		return fmt.Errorf("sqlite: put org member: %w", mapWriteErr(err))
	}
	return requireAffected(res)
}

func (s *Store) GetOrgMember(ctx context.Context, orgID, userID string) (storage.OrgMember, error) {
	return scanOrgMember(s.q.QueryRowContext(ctx,
		`SELECT `+orgMemberColumns+` FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID))
}

// ListOrgMembers returns the organization's members ordered by create_time, user_id.
func (s *Store) ListOrgMembers(ctx context.Context, orgID string) ([]storage.OrgMember, error) {
	return s.listOrgMembers(ctx,
		`SELECT `+orgMemberColumns+` FROM org_members WHERE org_id = ? ORDER BY create_time, user_id`, orgID)
}

// ListUserOrgMemberships returns the user's memberships ordered by create_time, org_id.
func (s *Store) ListUserOrgMemberships(ctx context.Context, userID string) ([]storage.OrgMember, error) {
	return s.listOrgMembers(ctx,
		`SELECT `+orgMemberColumns+` FROM org_members WHERE user_id = ? ORDER BY create_time, org_id`, userID)
}

func (s *Store) listOrgMembers(ctx context.Context, query, arg string) ([]storage.OrgMember, error) {
	rows, err := s.q.QueryContext(ctx, query, arg)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list org members: %w", err)
	}
	defer rows.Close()
	var out []storage.OrgMember
	for rows.Next() {
		m, err := scanOrgMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteOrgMember(ctx context.Context, orgID, userID string) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID)
	if err != nil {
		return fmt.Errorf("sqlite: delete org member: %w", err)
	}
	return requireAffected(res)
}
