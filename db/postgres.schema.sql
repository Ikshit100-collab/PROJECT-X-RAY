-- Project X-Ray Production PostgreSQL + pg-boss Migration Schema
-- Local development uses Node.js built-in SQLite (node:sqlite) behind the same store interface.
-- Use this schema when scaling Project X-Ray to multi-user / cloud deployments.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS projects (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  target_type     TEXT NOT NULL, -- 'javascript' | 'electron' | 'apk' | 'pe' | 'elf' | 'dotnet' | 'archive' | 'file'
  primary_sha256  CHAR(64),
  authorized_note TEXT NOT NULL DEFAULT 'Owner-authorized local analysis',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS artifacts (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  sha256        CHAR(64) NOT NULL,
  size_bytes    BIGINT NOT NULL,
  mime_type     TEXT NOT NULL DEFAULT 'application/octet-stream',
  detected_kind TEXT NOT NULL,
  storage_key   TEXT NOT NULL,
  is_directory  BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, sha256, name)
);

CREATE TABLE IF NOT EXISTS analysis_jobs (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id   UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  artifact_id  UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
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

CREATE TABLE IF NOT EXISTS evidence_records (
  evidence_id      TEXT PRIMARY KEY,
  project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  artifact_id      UUID REFERENCES artifacts(id) ON DELETE SET NULL,
  job_id           UUID REFERENCES analysis_jobs(id) ON DELETE SET NULL,
  operation        TEXT NOT NULL,
  provider_id      TEXT,
  provider_name    TEXT,
  confidence       TEXT, -- 'observed' | 'derived' | 'unknown'
  authority        TEXT,
  subject_sha256   CHAR(64),
  summary_json     JSONB NOT NULL,
  storage_key_full TEXT NOT NULL,
  limitations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  untrusted        BOOLEAN NOT NULL DEFAULT TRUE,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id   UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  evidence_id  TEXT NOT NULL REFERENCES evidence_records(evidence_id) ON DELETE CASCADE,
  rule_id      TEXT NOT NULL,
  title        TEXT NOT NULL,
  severity     TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info','unknown')),
  status       TEXT NOT NULL, -- 'observed' | 'pass' | 'fail' | 'unknown' | 'unassessed'
  observation  TEXT NOT NULL,
  remediation  TEXT NOT NULL DEFAULT '',
  location     TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS unknowns (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  evidence_id TEXT REFERENCES evidence_records(evidence_id) ON DELETE SET NULL,
  description TEXT NOT NULL,
  reason      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','accepted')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS copilot_messages (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id         UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  role               TEXT NOT NULL CHECK (role IN ('user','assistant')),
  mode               TEXT NOT NULL DEFAULT 'deterministic', -- 'gemini' | 'openai-compat' | 'deterministic'
  content            TEXT NOT NULL,
  cited_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_jobs_project ON analysis_jobs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_project ON evidence_records(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, severity);
CREATE INDEX IF NOT EXISTS idx_unknowns_project ON unknowns(project_id, status);
