ALTER TABLE users ADD COLUMN code TEXT;
CREATE UNIQUE INDEX users_code ON users(code);

CREATE TABLE friends (
  from_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  accepted INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (from_id, to_id)
);
CREATE INDEX friends_to ON friends(to_id);
-- одна запись на пару, в какую бы сторону ни отправили заявку
CREATE UNIQUE INDEX friends_pair ON friends(min(from_id, to_id), max(from_id, to_id));
