CREATE TABLE users (
  id TEXT PRIMARY KEY,
  phone TEXT UNIQUE,
  google_sub TEXT UNIQUE,
  email TEXT,
  name TEXT,
  pass_hash TEXT,
  pass_salt TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE attempts (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
