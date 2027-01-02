ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK(mfa_enabled IN (0,1));
ALTER TABLE users ADD COLUMN mfa_secret_ciphertext TEXT;
ALTER TABLE users ADD COLUMN mfa_secret_iv TEXT;
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
 id TEXT PRIMARY KEY,
 user_id INTEGER NOT NULL REFERENCES users(id),
 code_hash TEXT NOT NULL,
 used_at TEXT,
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user ON mfa_recovery_codes(user_id,used_at);
