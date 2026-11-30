CREATE TABLE org_members (
  org_id      TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        SMALLINT NOT NULL CHECK (role IN (1, 2)),  -- 1 member, 2 owner
  create_time BIGINT NOT NULL,
  update_time BIGINT NOT NULL,
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX org_members_user ON org_members(user_id);
