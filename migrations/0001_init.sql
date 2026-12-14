-- Users table for Email + Password authentication
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- Cloud save progress per user (stores TAK BSN save JSON + tutorial state)
CREATE TABLE IF NOT EXISTS saves (
  user_id TEXT PRIMARY KEY,
  save_data TEXT NOT NULL,
  academy_done INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
