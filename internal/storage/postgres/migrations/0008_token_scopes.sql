-- T036: scoped and read-only API tokens for CI/CD.
ALTER TABLE tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'write' CHECK (scope IN ('read', 'write'));
ALTER TABLE tokens ADD COLUMN owner_id TEXT NOT NULL DEFAULT '';
