package postgres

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
	tag, err := s.q.Exec(ctx, `INSERT INTO org_members (`+orgMemberColumns+`)
SELECT $1::text, $2::text, $3::smallint, $4::bigint, $5::bigint
WHERE EXISTS (SELECT 1 FROM owners WHERE id = $1::text AND kind = $6::smallint)
  AND EXISTS (SELECT 1 FROM users WHERE id = $2::text)
ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role, update_time = EXCLUDED.update_time`,
		m.OrgID, m.UserID, m.Role, micros(m.CreateTime), micros(m.UpdateTime), storage.OwnerKindOrganization)
	if err != nil {
		return fmt.Errorf("postgres: put org member: %w", mapWriteErr(err))
	}
	return requireAffected(tag)
}

func (s *Store) GetOrgMember(ctx context.Context, orgID, userID string) (storage.OrgMember, error) {
	return scanOrgMember(s.q.QueryRow(ctx,
		`SELECT `+orgMemberColumns+` FROM org_members WHERE org_id = $1 AND user_id = $2`, orgID, userID))
}

// ListOrgMembers returns the organization's members ordered by create_time, user_id.
func (s *Store) ListOrgMembers(ctx context.Context, orgID string) ([]storage.OrgMember, error) {
	return s.listOrgMembers(ctx,
		`SELECT `+orgMemberColumns+` FROM org_members WHERE org_id = $1 ORDER BY create_time, user_id`, orgID)
}

// ListUserOrgMemberships returns the user's memberships ordered by create_time, org_id.
func (s *Store) ListUserOrgMemberships(ctx context.Context, userID string) ([]storage.OrgMember, error) {
	return s.listOrgMembers(ctx,
		`SELECT `+orgMemberColumns+` FROM org_members WHERE user_id = $1 ORDER BY create_time, org_id`, userID)
}

func (s *Store) listOrgMembers(ctx context.Context, query, arg string) ([]storage.OrgMember, error) {
	rows, err := s.q.Query(ctx, query, arg)
	if err != nil {
		return nil, fmt.Errorf("postgres: list org members: %w", err)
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
	tag, err := s.q.Exec(ctx, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, orgID, userID)
	if err != nil {
		return fmt.Errorf("postgres: delete org member: %w", err)
	}
	return requireAffected(tag)
}
