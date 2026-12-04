-- T023: persist upstream owner_id and module_id for external commits so v1/v1beta1
-- GraphService responses let buf CLI resolve cross-registry commit metadata.
ALTER TABLE external_commits ADD COLUMN owner_id TEXT NOT NULL DEFAULT '';
ALTER TABLE external_commits ADD COLUMN module_id TEXT NOT NULL DEFAULT '';
