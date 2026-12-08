CREATE TABLE IF NOT EXISTS patient_assignments (
 id TEXT PRIMARY KEY,
 patient_id TEXT NOT NULL,
 staff_user_id INTEGER NOT NULL,
 assigned_by INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
 created_at TEXT NOT NULL,
 UNIQUE(patient_id,staff_user_id),
 FOREIGN KEY(patient_id) REFERENCES patients(id),
 FOREIGN KEY(staff_user_id) REFERENCES users(id),
 FOREIGN KEY(assigned_by) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_patient_assignments_staff ON patient_assignments(staff_user_id,status);
CREATE INDEX IF NOT EXISTS idx_patient_assignments_patient ON patient_assignments(patient_id,status);
