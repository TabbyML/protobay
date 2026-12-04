-- T040: allow OrgRoleViewer (3) in org_members.role.
ALTER TABLE org_members DROP CONSTRAINT IF EXISTS org_members_role_check;
ALTER TABLE org_members ADD CONSTRAINT org_members_role_check CHECK (role IN (1, 2, 3));
