ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE device_authorizations (
  id               TEXT PRIMARY KEY,
  device_code_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(device_code_hash) = 32),
  user_code        TEXT NOT NULL UNIQUE,
  client_id        TEXT NOT NULL,
  client_name      TEXT NOT NULL DEFAULT '',
  status           SMALLINT NOT NULL CHECK (status IN (1, 2, 3, 4)),
  user_id          TEXT REFERENCES users(id) ON DELETE CASCADE,
  create_time      BIGINT NOT NULL,
  expire_time      BIGINT NOT NULL,
  last_poll_time   BIGINT
);
CREATE INDEX device_authorizations_expire ON device_authorizations(expire_time);
