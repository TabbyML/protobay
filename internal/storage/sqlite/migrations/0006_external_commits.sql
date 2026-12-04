-- T023: cached commits from upstream BSR-compatible registries and their dependencies.
CREATE TABLE external_commits (
  registry    TEXT NOT NULL,
  commit_id   TEXT NOT NULL,
  owner_name  TEXT NOT NULL,
  module_name TEXT NOT NULL,
  b5_digest   BLOB NOT NULL CHECK (length(b5_digest) = 64),
  create_time INTEGER NOT NULL,
  fetched_at  INTEGER NOT NULL,
  PRIMARY KEY (registry, commit_id)
) WITHOUT ROWID;

CREATE TABLE external_commit_files (
  registry  TEXT NOT NULL,
  commit_id TEXT NOT NULL,
  path      TEXT NOT NULL,
  file_type INTEGER NOT NULL CHECK (file_type IN (1, 2, 3)),
  digest    BLOB NOT NULL CHECK (length(digest) = 64),
  size      INTEGER NOT NULL DEFAULT 0 CHECK (size >= 0),
  PRIMARY KEY (registry, commit_id, path),
  FOREIGN KEY (registry, commit_id) REFERENCES external_commits(registry, commit_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE external_commit_deps (
  registry      TEXT NOT NULL,
  commit_id     TEXT NOT NULL,
  dep_registry  TEXT NOT NULL,
  dep_commit_id TEXT NOT NULL,
  direct        INTEGER NOT NULL CHECK (direct IN (0, 1)),
  PRIMARY KEY (registry, commit_id, dep_registry, dep_commit_id),
  FOREIGN KEY (registry, commit_id) REFERENCES external_commits(registry, commit_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE commit_external_deps (
  commit_id     TEXT NOT NULL REFERENCES commits(id) ON DELETE CASCADE,
  dep_registry  TEXT NOT NULL,
  dep_commit_id TEXT NOT NULL,
  direct        INTEGER NOT NULL CHECK (direct IN (0, 1)),
  PRIMARY KEY (commit_id, dep_registry, dep_commit_id),
  FOREIGN KEY (dep_registry, dep_commit_id) REFERENCES external_commits(registry, commit_id) ON DELETE RESTRICT
) WITHOUT ROWID;
CREATE INDEX commit_external_deps_dep ON commit_external_deps(dep_registry, dep_commit_id);
