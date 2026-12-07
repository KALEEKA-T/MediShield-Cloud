CREATE TABLE IF NOT EXISTS patients (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  patient_ref TEXT NOT NULL,
  display_name TEXT NOT NULL,
  contact_email TEXT,
  notes TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','archived')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(user_id, patient_ref),
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_patients_user_created ON patients(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS access_requests (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  patient_id TEXT,
  requester TEXT NOT NULL,
  resource TEXT NOT NULL,
  purpose TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','cancelled')),
  requested_at TEXT NOT NULL,
  decided_at TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id),
  FOREIGN KEY(patient_id) REFERENCES patients(id)
);
CREATE INDEX IF NOT EXISTS idx_access_user_date ON access_requests(user_id, requested_at DESC);

CREATE TABLE IF NOT EXISTS consents (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  patient_id TEXT,
  grantee TEXT NOT NULL,
  purpose TEXT NOT NULL,
  data_scope TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
  granted_at TEXT NOT NULL,
  expires_at TEXT,
  revoked_at TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id),
  FOREIGN KEY(patient_id) REFERENCES patients(id)
);
CREATE INDEX IF NOT EXISTS idx_consents_user_date ON consents(user_id, granted_at DESC);

CREATE TABLE IF NOT EXISTS privacy_requests (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  patient_id TEXT,
  request_type TEXT NOT NULL CHECK(request_type IN ('access_copy','correction','deletion','portability')),
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','in_review','completed','rejected','cancelled')),
  requested_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolution_note TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(user_id) REFERENCES users(id),
  FOREIGN KEY(patient_id) REFERENCES patients(id)
);
CREATE INDEX IF NOT EXISTS idx_privacy_user_date ON privacy_requests(user_id, requested_at DESC);
