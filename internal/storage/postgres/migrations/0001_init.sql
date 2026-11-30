CREATE TABLE owners (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  kind        SMALLINT NOT NULL CHECK (kind IN (1, 2)),      -- 1 user, 2 organization
  description TEXT NOT NULL DEFAULT '',
  create_time BIGINT NOT NULL,
  update_time BIGINT NOT NULL
);
CREATE UNIQUE INDEX owners_name_ci ON owners (lower(name));

CREATE TABLE users (                                         -- username = owners.name
  id          TEXT PRIMARY KEY REFERENCES owners(id) ON DELETE CASCADE,
  is_admin    BOOLEAN NOT NULL DEFAULT FALSE,
  deactivated BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE tokens (
  id             TEXT PRIMARY KEY,
  user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash     BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),  -- sha256(token)
  note           TEXT NOT NULL DEFAULT '',
  create_time    BIGINT NOT NULL,
  expire_time    BIGINT,
  last_used_time BIGINT
);
CREATE INDEX tokens_user_id ON tokens(user_id);

CREATE TABLE modules (
  id                 TEXT PRIMARY KEY,
  owner_id           TEXT NOT NULL REFERENCES owners(id) ON DELETE RESTRICT,
  name               TEXT NOT NULL,
  visibility         SMALLINT NOT NULL CHECK (visibility IN (1, 2)),
  state              SMALLINT NOT NULL DEFAULT 1 CHECK (state IN (1, 2)),
  description        TEXT NOT NULL DEFAULT '',
  url                TEXT NOT NULL DEFAULT '',
  default_label_name TEXT NOT NULL DEFAULT 'main',
  create_time        BIGINT NOT NULL,
  update_time        BIGINT NOT NULL
);
CREATE UNIQUE INDEX modules_owner_name_ci ON modules (owner_id, lower(name));

CREATE TABLE commits (
  id                 TEXT PRIMARY KEY,
  module_id          TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
  owner_id           TEXT NOT NULL REFERENCES owners(id),
  b5_digest          BYTEA NOT NULL CHECK (octet_length(b5_digest) = 64),
  b4_digest          BYTEA NOT NULL CHECK (octet_length(b4_digest) = 64),
  v1_buf_yaml_digest BYTEA NOT NULL,
  v1_buf_lock_digest BYTEA,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  source_control_url TEXT NOT NULL DEFAULT '',
  create_time        BIGINT NOT NULL,
  UNIQUE (module_id, b5_digest)
);
CREATE INDEX commits_module_create ON commits(module_id, create_time);

CREATE TABLE commit_files (
  commit_id TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  path      TEXT NOT NULL,
  file_type SMALLINT NOT NULL CHECK (file_type IN (1, 2, 3)),
  digest    BYTEA NOT NULL CHECK (octet_length(digest) = 64),
  PRIMARY KEY (commit_id, path)
);

CREATE TABLE commit_deps (                                   -- full transitive closure
  commit_id     TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  dep_commit_id TEXT NOT NULL REFERENCES commits(id) ON DELETE RESTRICT,
  direct        BOOLEAN NOT NULL,
  PRIMARY KEY (commit_id, dep_commit_id)
);
CREATE INDEX commit_deps_dep ON commit_deps(dep_commit_id);

CREATE TABLE labels (
  id                 TEXT PRIMARY KEY,
  module_id          TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
  owner_id           TEXT NOT NULL REFERENCES owners(id),
  name               TEXT NOT NULL,
  commit_id          TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  create_time        BIGINT NOT NULL,
  update_time        BIGINT NOT NULL,
  archive_time       BIGINT,
  UNIQUE (module_id, name)
);
CREATE INDEX labels_commit ON labels(commit_id);

CREATE TABLE label_history (
  id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  label_id           TEXT NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
  commit_id          TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  create_time        BIGINT NOT NULL
);
CREATE INDEX label_history_label ON label_history(label_id, id);
