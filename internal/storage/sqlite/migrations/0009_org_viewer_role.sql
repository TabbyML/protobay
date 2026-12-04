-- T040: allow OrgRoleViewer (3) in org_members.role.
CREATE TABLE org_members_new (
  org_id      TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        INTEGER NOT NULL CHECK (role IN (1, 2, 3)),   -- 1 member, 2 owner, 3 viewer
  create_time INTEGER NOT NULL,
  update_time INTEGER NOT NULL,
  PRIMARY KEY (org_id, user_id)
) WITHOUT ROWID;

INSERT INTO org_members_new (org_id, user_id, role, create_time, update_time)
SELECT org_id, user_id, role, create_time, update_time FROM org_members;

DROP TABLE org_members;
ALTER TABLE org_members_new RENAME TO org_members;
CREATE INDEX org_members_user ON org_members(user_id);
