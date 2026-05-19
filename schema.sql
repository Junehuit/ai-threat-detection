-- AI Threat Detection Framework — SQLite schema
-- Compatible with PostgreSQL with minor type tweaks (SERIAL, TIMESTAMPTZ).

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  metadata_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  source_id TEXT REFERENCES sources(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  severity_hint TEXT,
  payload_json TEXT NOT NULL,
  received_at TEXT NOT NULL DEFAULT (datetime('now')),
  analyzed_at TEXT,
  CHECK (event_type IN ('auth', 'network', 'process', 'file', 'cloud', 'generic'))
);

CREATE TABLE IF NOT EXISTS detection_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  rule_type TEXT NOT NULL,
  definition_json TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (rule_type IN ('pattern', 'threshold', 'ioc_list')),
  CHECK (severity IN ('low', 'medium', 'high', 'critical'))
);

CREATE TABLE IF NOT EXISTS model_registry (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  trained_at TEXT,
  artifact_path TEXT,
  metrics_json TEXT,
  is_active INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS threat_findings (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
  finding_type TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  confidence REAL NOT NULL,
  severity TEXT NOT NULL,
  rule_id TEXT REFERENCES detection_rules(id) ON DELETE SET NULL,
  features_json TEXT,
  model_score REAL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (finding_type IN ('rule_match', 'anomaly', 'hybrid', 'informational')),
  CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  CHECK (confidence >= 0 AND confidence <= 1)
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES threat_findings(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'open',
  assigned_to TEXT,
  notes TEXT,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (status IN ('open', 'investigating', 'closed_false_positive', 'closed_confirmed'))
);

CREATE INDEX IF NOT EXISTS idx_security_events_received ON security_events(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_source ON security_events(source_id);
CREATE INDEX IF NOT EXISTS idx_threat_findings_event ON threat_findings(event_id);
CREATE INDEX IF NOT EXISTS idx_threat_findings_created ON threat_findings(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
