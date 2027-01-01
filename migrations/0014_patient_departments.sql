ALTER TABLE patients ADD COLUMN department_id TEXT REFERENCES departments(id);
CREATE INDEX IF NOT EXISTS idx_patients_department ON patients(workspace_id,department_id,status);
