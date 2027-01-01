CREATE TABLE IF NOT EXISTS privacy_request_actions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES privacy_requests(id),
  workspace_id TEXT NOT NULL,
  actor_user_id INTEGER NOT NULL REFERENCES users(id),
  action_type TEXT NOT NULL CHECK(action_type IN ('identity_verified','evidence_reviewed','owner_assigned','provider_checked','case_note')),
  note TEXT NOT NULL CHECK(length(note) BETWEEN 1 AND 500),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_privacy_request_actions_request
  ON privacy_request_actions(workspace_id, request_id, created_at);
