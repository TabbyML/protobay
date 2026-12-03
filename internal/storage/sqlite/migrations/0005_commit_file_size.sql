-- T026: record file byte size on commit_files for per-account storage quotas.
ALTER TABLE commit_files ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0);
