CREATE TABLE IF NOT EXISTS document_versions (
 id TEXT PRIMARY KEY,
 document_id TEXT NOT NULL REFERENCES documents(id),
 workspace_id TEXT NOT NULL,
 version_number INTEGER NOT NULL,
 name TEXT NOT NULL,
 object_key TEXT NOT NULL,
 mime_type TEXT NOT NULL,
 size_bytes INTEGER NOT NULL,
 checksum_sha256 TEXT NOT NULL,
 aws_status TEXT NOT NULL,
 azure_status TEXT NOT NULL,
 created_by INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL,
 UNIQUE(document_id,version_number)
);
CREATE INDEX IF NOT EXISTS idx_document_versions_history ON document_versions(workspace_id,document_id,version_number DESC);
