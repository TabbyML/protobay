CREATE TABLE web_sessions (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX web_sessions_user_id ON web_sessions(user_id);
CREATE INDEX web_sessions_expires_at ON web_sessions(expires_at);
