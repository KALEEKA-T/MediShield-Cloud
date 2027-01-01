CREATE TABLE IF NOT EXISTS privacy_fulfilments (
 id TEXT PRIMARY KEY,
 request_id TEXT NOT NULL REFERENCES privacy_requests(id),
 workspace_id TEXT NOT NULL,
 action TEXT NOT NULL CHECK(action IN ('access_copy_prepared','correction_applied','deletion_completed','portability_package_prepared','unable_to_fulfil')),
 evidence_reference TEXT NOT NULL CHECK(length(evidence_reference) BETWEEN 1 AND 240),
 note TEXT NOT NULL CHECK(length(note) BETWEEN 1 AND 1000),
 verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
 actor_user_id INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_privacy_fulfilments_request
 ON privacy_fulfilments(workspace_id,request_id,created_at);
