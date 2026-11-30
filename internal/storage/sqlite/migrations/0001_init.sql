CREATE TABLE owners (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL COLLATE NOCASE UNIQUE,
  kind        INTEGER NOT NULL CHECK (kind IN (1, 2)),       -- 1 user, 2 organization
  description TEXT NOT NULL DEFAULT '',
  create_time INTEGER NOT NULL,
  update_time INTEGER NOT NULL
);

CREATE TABLE users (                                         -- username = owners.name
  id          TEXT PRIMARY KEY REFERENCES owners(id) ON DELETE CASCADE,
  is_admin    INTEGER NOT NULL DEFAULT 0,
  deactivated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE tokens (
  id             TEXT PRIMARY KEY,
  user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash     BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),  -- sha256(token)
  note           TEXT NOT NULL DEFAULT '',
  create_time    INTEGER NOT NULL,
  expire_time    INTEGER,
  last_used_time INTEGER
);
CREATE INDEX tokens_user_id ON tokens(user_id);

CREATE TABLE modules (
  id                 TEXT PRIMARY KEY,
  owner_id           TEXT NOT NULL REFERENCES owners(id) ON DELETE RESTRICT,
  name               TEXT NOT NULL COLLATE NOCASE,
  visibility         INTEGER NOT NULL CHECK (visibility IN (1, 2)),
  state              INTEGER NOT NULL DEFAULT 1 CHECK (state IN (1, 2)),
  description        TEXT NOT NULL DEFAULT '',
  url                TEXT NOT NULL DEFAULT '',
  default_label_name TEXT NOT NULL DEFAULT 'main',
  create_time        INTEGER NOT NULL,
  update_time        INTEGER NOT NULL,
  UNIQUE (owner_id, name)
);

CREATE TABLE commits (
  id                 TEXT PRIMARY KEY,
  module_id          TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
  owner_id           TEXT NOT NULL REFERENCES owners(id),
  b5_digest          BLOB NOT NULL CHECK (length(b5_digest) = 64),
  b4_digest          BLOB NOT NULL CHECK (length(b4_digest) = 64),
  v1_buf_yaml_digest BLOB NOT NULL,
  v1_buf_lock_digest BLOB,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  source_control_url TEXT NOT NULL DEFAULT '',
  create_time        INTEGER NOT NULL,
  UNIQUE (module_id, b5_digest)
);
CREATE INDEX commits_module_create ON commits(module_id, create_time);

CREATE TABLE commit_files (
  commit_id TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  path      TEXT NOT NULL,
  file_type INTEGER NOT NULL CHECK (file_type IN (1, 2, 3)),
  digest    BLOB NOT NULL CHECK (length(digest) = 64),
  PRIMARY KEY (commit_id, path)
) WITHOUT ROWID;

CREATE TABLE commit_deps (                                   -- full transitive closure
  commit_id     TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  dep_commit_id TEXT NOT NULL REFERENCES commits(id) ON DELETE RESTRICT,
  direct        INTEGER NOT NULL CHECK (direct IN (0, 1)),
  PRIMARY KEY (commit_id, dep_commit_id)
) WITHOUT ROWID;
CREATE INDEX commit_deps_dep ON commit_deps(dep_commit_id);

CREATE TABLE labels (
  id                 TEXT PRIMARY KEY,
  module_id          TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
  owner_id           TEXT NOT NULL REFERENCES owners(id),
  name               TEXT NOT NULL,
  commit_id          TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  create_time        INTEGER NOT NULL,
  update_time        INTEGER NOT NULL,
  archive_time       INTEGER,
  UNIQUE (module_id, name)
);
CREATE INDEX labels_commit ON labels(commit_id);

CREATE TABLE label_history (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  label_id           TEXT NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
  commit_id          TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  create_time        INTEGER NOT NULL
);
CREATE INDEX label_history_label ON label_history(label_id, id);
