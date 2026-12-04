-- T023: cached commits from upstream BSR-compatible registries and their dependencies.
CREATE TABLE external_commits (
  registry    TEXT NOT NULL,
  commit_id   TEXT NOT NULL,
  owner_name  TEXT NOT NULL,
  module_name TEXT NOT NULL,
  b5_digest   BYTEA NOT NULL CHECK (octet_length(b5_digest) = 64),
  create_time BIGINT NOT NULL,
  fetched_at  BIGINT NOT NULL,
  PRIMARY KEY (registry, commit_id)
);

CREATE TABLE external_commit_files (
  registry  TEXT NOT NULL,
  commit_id TEXT NOT NULL,
  path      TEXT NOT NULL,
  file_type SMALLINT NOT NULL CHECK (file_type IN (1, 2, 3)),
  digest    BYTEA NOT NULL CHECK (octet_length(digest) = 64),
  size      BIGINT NOT NULL DEFAULT 0 CHECK (size >= 0),
  PRIMARY KEY (registry, commit_id, path),
  FOREIGN KEY (registry, commit_id) REFERENCES external_commits(registry, commit_id) ON DELETE CASCADE
);

CREATE TABLE external_commit_deps (
  registry      TEXT NOT NULL,
  commit_id     TEXT NOT NULL,
  dep_registry  TEXT NOT NULL,
  dep_commit_id TEXT NOT NULL,
  direct        BOOLEAN NOT NULL,
  PRIMARY KEY (registry, commit_id, dep_registry, dep_commit_id),
  FOREIGN KEY (registry, commit_id) REFERENCES external_commits(registry, commit_id) ON DELETE CASCADE
);

CREATE TABLE commit_external_deps (
  commit_id     TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  dep_registry  TEXT NOT NULL,
  dep_commit_id TEXT NOT NULL,
  direct        BOOLEAN NOT NULL,
  PRIMARY KEY (commit_id, dep_registry, dep_commit_id),
  FOREIGN KEY (dep_registry, dep_commit_id) REFERENCES external_commits(registry, commit_id) ON DELETE RESTRICT
);
CREATE INDEX commit_external_deps_dep ON commit_external_deps(dep_registry, dep_commit_id);
