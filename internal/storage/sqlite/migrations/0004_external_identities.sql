-- T030: external OAuth2 provider accounts, keyed by (provider, subject).
CREATE TABLE external_identities (
  provider    TEXT NOT NULL,
  subject     TEXT NOT NULL,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  create_time INTEGER NOT NULL,
  PRIMARY KEY (provider, subject)
) WITHOUT ROWID;
CREATE INDEX external_identities_user ON external_identities(user_id);
