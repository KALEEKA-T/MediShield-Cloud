ALTER TABLE documents ADD COLUMN checksum_sha256 TEXT;
ALTER TABLE documents ADD COLUMN aws_verified_at TEXT;
ALTER TABLE documents ADD COLUMN azure_verified_at TEXT;
CREATE INDEX IF NOT EXISTS idx_documents_integrity
  ON documents(workspace_id, replication_status, created_at);
