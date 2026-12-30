CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  actor_user_id INTEGER,
  event_type TEXT NOT NULL,
  resource_id TEXT,
  source TEXT NOT NULL DEFAULT 'application',
  outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','failure')),
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  FOREIGN KEY(actor_user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_security_events_workspace_time ON security_events(workspace_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_actor_time ON security_events(actor_user_id,created_at DESC);
CREATE TABLE IF NOT EXISTS security_alerts (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  actor_user_id INTEGER,
  event_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','investigating','resolved','dismissed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(actor_user_id) REFERENCES users(id),
  FOREIGN KEY(event_id) REFERENCES security_events(id)
);
CREATE INDEX IF NOT EXISTS idx_security_alerts_workspace_status ON security_alerts(workspace_id,status,created_at DESC);
