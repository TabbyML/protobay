CREATE TABLE org_members (
  org_id      TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        INTEGER NOT NULL CHECK (role IN (1, 2)),   -- 1 member, 2 owner
  create_time INTEGER NOT NULL,
  update_time INTEGER NOT NULL,
  PRIMARY KEY (org_id, user_id)
) WITHOUT ROWID;
CREATE INDEX org_members_user ON org_members(user_id);
