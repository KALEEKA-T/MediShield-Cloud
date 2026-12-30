-- Link every newly uploaded document to a workspace patient for patient-scoped grants.
ALTER TABLE documents ADD COLUMN patient_id TEXT REFERENCES patients(id);
CREATE INDEX IF NOT EXISTS idx_documents_patient_workspace
  ON documents(patient_id, workspace_id, deleted_at);
