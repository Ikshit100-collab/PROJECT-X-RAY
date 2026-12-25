-- PROJECT X-RAY — Complete Supabase PostgreSQL Schema (Isolated `xray` Schema)
-- Mirrors all 23 local SQLite tables (migrations v1-v6) inside a dedicated private schema
-- so it never collides with existing tables in `public`.
-- Security: RLS is enabled on EVERY table with NO anon/authenticated policies (deny-by-default).
-- Server-side access uses SUPABASE_SERVICE_ROLE_KEY (never exposed to frontend code).

CREATE SCHEMA IF NOT EXISTS xray;

CREATE TABLE IF NOT EXISTS xray.schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.users (
  id            TEXT PRIMARY KEY,
  email         TEXT UNIQUE NOT NULL,
  display_name  TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'Lead Researcher',
  access_role   TEXT NOT NULL DEFAULT 'analyst' CHECK (access_role IN ('admin','analyst','viewer')),
  organization  TEXT NOT NULL DEFAULT 'Local Intelligence Lab',
  password_hash TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.sessions (
  token      TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES xray.users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS xray.settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS xray.user_settings (
  user_id               TEXT PRIMARY KEY REFERENCES xray.users(id) ON DELETE CASCADE,
  retention_days        INTEGER NOT NULL DEFAULT 30,
  default_report_format TEXT NOT NULL DEFAULT 'pdf',
  auto_delete_uploads   BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.projects (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  target_type     TEXT NOT NULL,
  primary_sha256  TEXT,
  authorized_note TEXT NOT NULL DEFAULT 'Owner-authorized analysis',
  owner_user_id   TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.artifacts (
  id            TEXT PRIMARY KEY,
  project_id    TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  size_bytes    BIGINT NOT NULL,
  mime_type     TEXT NOT NULL DEFAULT 'application/octet-stream',
  detected_kind TEXT NOT NULL,
  local_path    TEXT NOT NULL DEFAULT '',
  storage_key   TEXT,
  is_directory  BOOLEAN NOT NULL DEFAULT FALSE,
  source_mode   TEXT NOT NULL DEFAULT 'upload',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.analysis_jobs (
  id           TEXT PRIMARY KEY,
  project_id   TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  artifact_id  TEXT NOT NULL REFERENCES xray.artifacts(id) ON DELETE CASCADE,
  tool_name    TEXT NOT NULL,
  args_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
  status       TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed','cancelled')),
  progress_pct INTEGER NOT NULL DEFAULT 0,
  stage        TEXT NOT NULL DEFAULT 'queued',
  evidence_id  TEXT,
  error_text   TEXT,
  duration_ms  INTEGER,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at   TIMESTAMPTZ,
  finished_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS xray.evidence_records (
  evidence_id      TEXT PRIMARY KEY,
  project_id       TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  artifact_id      TEXT REFERENCES xray.artifacts(id) ON DELETE SET NULL,
  job_id           TEXT REFERENCES xray.analysis_jobs(id) ON DELETE SET NULL,
  operation        TEXT NOT NULL,
  provider_id      TEXT,
  provider_name    TEXT,
  confidence       TEXT,
  authority        TEXT,
  subject_sha256   TEXT,
  summary_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
  limitations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  untrusted        BOOLEAN NOT NULL DEFAULT TRUE,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.findings (
  id          TEXT PRIMARY KEY,
  project_id  TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  evidence_id TEXT NOT NULL REFERENCES xray.evidence_records(evidence_id) ON DELETE CASCADE,
  rule_id     TEXT NOT NULL,
  title       TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info','unknown')),
  status      TEXT NOT NULL,
  observation TEXT NOT NULL,
  remediation TEXT NOT NULL DEFAULT '',
  location    TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.unknowns (
  id          TEXT PRIMARY KEY,
  project_id  TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  evidence_id TEXT REFERENCES xray.evidence_records(evidence_id) ON DELETE SET NULL,
  description TEXT NOT NULL,
  reason      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','accepted')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.copilot_messages (
  id                 TEXT PRIMARY KEY,
  project_id         TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  role               TEXT NOT NULL CHECK (role IN ('user','assistant')),
  mode               TEXT NOT NULL DEFAULT 'deterministic',
  content            TEXT NOT NULL,
  cited_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  metadata_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.apk_analyses (
  id               TEXT PRIMARY KEY,
  project_id       TEXT REFERENCES xray.projects(id) ON DELETE CASCADE,
  owner_user_id    TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  file_name        TEXT NOT NULL,
  package_name     TEXT,
  app_label        TEXT,
  version_name     TEXT,
  sha256           TEXT NOT NULL,
  sha1             TEXT NOT NULL,
  size_bytes       BIGINT NOT NULL,
  permission_count INTEGER NOT NULL DEFAULT 0,
  component_count  INTEGER NOT NULL DEFAULT 0,
  finding_count    INTEGER NOT NULL DEFAULT 0,
  result_json      JSONB NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.static_analyses (
  id              TEXT PRIMARY KEY,
  apk_analysis_id TEXT REFERENCES xray.apk_analyses(id) ON DELETE CASCADE,
  project_id      TEXT REFERENCES xray.projects(id) ON DELETE CASCADE,
  owner_user_id   TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  target_name     TEXT NOT NULL,
  target_sha256   TEXT NOT NULL,
  dex_count       INTEGER NOT NULL DEFAULT 0,
  class_count     INTEGER NOT NULL DEFAULT 0,
  confirmed_count INTEGER NOT NULL DEFAULT 0,
  heuristic_count INTEGER NOT NULL DEFAULT 0,
  result_json     JSONB NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.binary_analyses (
  id            TEXT PRIMARY KEY,
  project_id    TEXT REFERENCES xray.projects(id) ON DELETE CASCADE,
  owner_user_id TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  file_name     TEXT NOT NULL,
  local_path    TEXT NOT NULL DEFAULT '',
  format        TEXT NOT NULL,
  architecture  TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  size_bytes    BIGINT NOT NULL,
  section_count INTEGER NOT NULL DEFAULT 0,
  symbol_count  INTEGER NOT NULL DEFAULT 0,
  result_json   JSONB NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.comparisons (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL,
  owner_user_id TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  left_name     TEXT NOT NULL,
  right_name    TEXT NOT NULL,
  result_json   JSONB NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.investigation_notes (
  id         TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES xray.projects(id) ON DELETE CASCADE,
  user_id    TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  author     TEXT NOT NULL,
  content    TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.saved_reports (
  id                  TEXT PRIMARY KEY,
  project_id          TEXT REFERENCES xray.projects(id) ON DELETE SET NULL,
  owner_user_id       TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  report_type         TEXT NOT NULL,
  format              TEXT NOT NULL,
  title               TEXT NOT NULL,
  reproducible_digest TEXT NOT NULL,
  content_text        TEXT NOT NULL,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.audit_logs (
  id            TEXT PRIMARY KEY,
  user_id       TEXT,
  user_email    TEXT,
  action        TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id   TEXT,
  ip_address    TEXT,
  detail        TEXT NOT NULL DEFAULT '',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.lab_sessions (
  id                       TEXT PRIMARY KEY,
  project_id               TEXT REFERENCES xray.projects(id) ON DELETE SET NULL,
  apk_analysis_id          TEXT REFERENCES xray.apk_analyses(id) ON DELETE SET NULL,
  target_name              TEXT NOT NULL,
  target_sha256            TEXT,
  owner_user_id            TEXT REFERENCES xray.users(id) ON DELETE SET NULL,
  status                   TEXT NOT NULL,
  runner_mode              TEXT NOT NULL,
  execution_attempted      BOOLEAN NOT NULL DEFAULT FALSE,
  server_execution_blocked BOOLEAN NOT NULL DEFAULT TRUE,
  authorization_json       JSONB NOT NULL,
  isolation_policy_json    JSONB NOT NULL,
  resource_limits_json     JSONB NOT NULL,
  remote_session_id        TEXT,
  observations_json        JSONB,
  environment_destroyed_at TIMESTAMPTZ,
  destruction_status       TEXT NOT NULL DEFAULT 'not_created',
  destruction_receipt      TEXT,
  status_reason            TEXT NOT NULL DEFAULT '',
  created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS xray.lab_session_logs (
  id          TEXT PRIMARY KEY,
  session_id  TEXT NOT NULL REFERENCES xray.lab_sessions(id) ON DELETE CASCADE,
  timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  level       TEXT NOT NULL,
  category    TEXT NOT NULL,
  message     TEXT NOT NULL,
  detail_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS xray.external_intel_cache (
  cache_key        TEXT PRIMARY KEY,
  provider         TEXT NOT NULL,
  query_label      TEXT NOT NULL,
  source_url       TEXT NOT NULL,
  confidence_label TEXT NOT NULL,
  response_json    JSONB NOT NULL,
  fetched_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at       TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS xray.external_intel_history (
  id          TEXT PRIMARY KEY,
  project_id  TEXT,
  provider    TEXT NOT NULL,
  lookup_type TEXT NOT NULL,
  query       TEXT NOT NULL,
  status      TEXT NOT NULL,
  match_count INTEGER NOT NULL DEFAULT 0,
  cached      BOOLEAN NOT NULL DEFAULT FALSE,
  source_url  TEXT NOT NULL DEFAULT '',
  error_text  TEXT,
  checked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Performance indexes
CREATE INDEX IF NOT EXISTS idx_xray_projects_owner ON xray.projects(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_jobs_project ON xray.analysis_jobs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_evidence_project ON xray.evidence_records(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_findings_project ON xray.findings(project_id, severity);
CREATE INDEX IF NOT EXISTS idx_xray_unknowns_project ON xray.unknowns(project_id, status);
CREATE INDEX IF NOT EXISTS idx_xray_apk_created ON xray.apk_analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_static_created ON xray.static_analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_binary_created ON xray.binary_analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_notes_project ON xray.investigation_notes(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_saved_reports_owner ON xray.saved_reports(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_audit_created ON xray.audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_lab_sessions_created ON xray.lab_sessions(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_lab_logs_session ON xray.lab_session_logs(session_id, timestamp ASC);
CREATE INDEX IF NOT EXISTS idx_xray_ext_cache_provider ON xray.external_intel_cache(provider, expires_at);
CREATE INDEX IF NOT EXISTS idx_xray_ext_hist_checked ON xray.external_intel_history(checked_at DESC);

-- Defense-in-depth: revoke public access and enable RLS on every table
REVOKE ALL ON SCHEMA xray FROM PUBLIC, anon, authenticated;
REVOKE ALL ON ALL TABLES IN SCHEMA xray FROM PUBLIC, anon, authenticated;

ALTER TABLE xray.schema_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.user_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.analysis_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.evidence_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.unknowns ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.copilot_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.apk_analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.static_analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.binary_analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.comparisons ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.investigation_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.saved_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.lab_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.lab_session_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.external_intel_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE xray.external_intel_history ENABLE ROW LEVEL SECURITY;

INSERT INTO xray.schema_migrations (version, name) VALUES
  (1, 'initial_multiuser_owner_columns'),
  (2, 'investigation_notes_and_saved_reports'),
  (3, 'user_settings_and_audit_logs'),
  (4, 'copilot_message_metadata'),
  (5, 'xray_lab_sessions_and_logs'),
  (6, 'external_intelligence_cache_and_history')
ON CONFLICT (version) DO NOTHING;
