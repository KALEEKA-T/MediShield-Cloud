-- Approved access requests create a narrowly scoped, expiring document permission.
CREATE TABLE IF NOT EXISTS document_access_grants (
  id TEXT PRIMARY KEY,
  document_id TEXT NOT NULL,
  grantee_user_id INTEGER NOT NULL,
  granted_by INTEGER NOT NULL,
  access_request_id TEXT NOT NULL UNIQUE,
  purpose TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(document_id) REFERENCES documents(id),
  FOREIGN KEY(grantee_user_id) REFERENCES users(id),
  FOREIGN KEY(granted_by) REFERENCES users(id),
  FOREIGN KEY(access_request_id) REFERENCES access_requests(id)
);
CREATE INDEX IF NOT EXISTS idx_document_grants_user_expiry
  ON document_access_grants(grantee_user_id, expires_at, revoked_at);
CREATE INDEX IF NOT EXISTS idx_document_grants_document
  ON document_access_grants(document_id, revoked_at);
