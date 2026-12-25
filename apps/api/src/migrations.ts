import type { DatabaseSync } from "node:sqlite";

interface Migration {
  version: number;
  name: string;
  up: (db: DatabaseSync) => void;
}

function hasColumn(db: DatabaseSync, table: string, column: string): boolean {
  const rows = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  return rows.some((r) => r.name === column);
}

function addColumnIfMissing(db: DatabaseSync, table: string, column: string, def: string): void {
  if (!hasColumn(db, table, column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${def};`);
  }
}

const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: "initial_multiuser_owner_columns",
    up: (db) => {
      addColumnIfMissing(db, "projects", "owner_user_id", "TEXT");
      addColumnIfMissing(db, "apk_analyses", "owner_user_id", "TEXT");
      addColumnIfMissing(db, "static_analyses", "owner_user_id", "TEXT");
      addColumnIfMissing(db, "binary_analyses", "owner_user_id", "TEXT");
      addColumnIfMissing(db, "comparisons", "owner_user_id", "TEXT");
      addColumnIfMissing(db, "users", "access_role", "TEXT NOT NULL DEFAULT 'analyst'");
    },
  },
  {
    version: 2,
    name: "investigation_notes_and_saved_reports",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS investigation_notes (
          id         TEXT PRIMARY KEY,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          user_id    TEXT,
          author     TEXT NOT NULL,
          content    TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS saved_reports (
          id                  TEXT PRIMARY KEY,
          project_id          TEXT REFERENCES projects(id) ON DELETE SET NULL,
          owner_user_id       TEXT,
          report_type         TEXT NOT NULL,
          format              TEXT NOT NULL,
          title               TEXT NOT NULL,
          reproducible_digest TEXT NOT NULL,
          content_text        TEXT NOT NULL,
          created_at          TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_notes_project ON investigation_notes(project_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_saved_reports_owner ON saved_reports(owner_user_id, created_at DESC);
      `);
    },
  },
  {
    version: 3,
    name: "user_settings_and_audit_logs",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS user_settings (
          user_id               TEXT PRIMARY KEY,
          retention_days        INTEGER NOT NULL DEFAULT 30,
          default_report_format TEXT NOT NULL DEFAULT 'pdf',
          auto_delete_uploads   INTEGER NOT NULL DEFAULT 1,
          updated_at            TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
          id            TEXT PRIMARY KEY,
          user_id       TEXT,
          user_email    TEXT,
          action        TEXT NOT NULL,
          resource_type TEXT NOT NULL,
          resource_id   TEXT,
          ip_address    TEXT,
          detail        TEXT NOT NULL DEFAULT '',
          created_at    TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id, created_at DESC);
      `);
    },
  },
  {
    version: 4,
    name: "copilot_message_metadata",
    up: (db) => {
      addColumnIfMissing(db, "copilot_messages", "metadata_json", "TEXT NOT NULL DEFAULT '{}'");
    },
  },
  {
    version: 5,
    name: "xray_lab_sessions_and_logs",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS lab_sessions (
          id                       TEXT PRIMARY KEY,
          project_id               TEXT REFERENCES projects(id) ON DELETE SET NULL,
          apk_analysis_id          TEXT REFERENCES apk_analyses(id) ON DELETE SET NULL,
          target_name              TEXT NOT NULL,
          target_sha256            TEXT,
          owner_user_id            TEXT,
          status                   TEXT NOT NULL,
          runner_mode              TEXT NOT NULL,
          execution_attempted      INTEGER NOT NULL DEFAULT 0,
          server_execution_blocked INTEGER NOT NULL DEFAULT 1,
          authorization_json       TEXT NOT NULL,
          isolation_policy_json    TEXT NOT NULL,
          resource_limits_json     TEXT NOT NULL,
          remote_session_id        TEXT,
          observations_json        TEXT,
          environment_destroyed_at TEXT,
          destruction_status       TEXT NOT NULL DEFAULT 'not_created',
          destruction_receipt      TEXT,
          status_reason            TEXT NOT NULL DEFAULT '',
          created_at               TEXT NOT NULL,
          updated_at               TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS lab_session_logs (
          id          TEXT PRIMARY KEY,
          session_id  TEXT NOT NULL REFERENCES lab_sessions(id) ON DELETE CASCADE,
          timestamp   TEXT NOT NULL,
          level       TEXT NOT NULL,
          category    TEXT NOT NULL,
          message     TEXT NOT NULL,
          detail_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE INDEX IF NOT EXISTS idx_lab_sessions_created ON lab_sessions(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_lab_sessions_owner ON lab_sessions(owner_user_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_lab_logs_session ON lab_session_logs(session_id, timestamp ASC);
      `);
    },
  },
  {
    version: 6,
    name: "external_intelligence_cache_and_history",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS external_intel_cache (
          cache_key        TEXT PRIMARY KEY,
          provider         TEXT NOT NULL,
          query_label      TEXT NOT NULL,
          source_url       TEXT NOT NULL,
          confidence_label TEXT NOT NULL,
          response_json    TEXT NOT NULL,
          fetched_at       TEXT NOT NULL,
          expires_at       TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS external_intel_history (
          id           TEXT PRIMARY KEY,
          project_id   TEXT,
          provider     TEXT NOT NULL,
          lookup_type  TEXT NOT NULL,
          query        TEXT NOT NULL,
          status       TEXT NOT NULL,
          match_count  INTEGER NOT NULL DEFAULT 0,
          cached       INTEGER NOT NULL DEFAULT 0,
          source_url   TEXT NOT NULL DEFAULT '',
          error_text   TEXT,
          checked_at   TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_ext_cache_provider ON external_intel_cache(provider, expires_at);
        CREATE INDEX IF NOT EXISTS idx_ext_hist_checked ON external_intel_history(checked_at DESC);
      `);
    },
  },
];

export function runMigrations(db: DatabaseSync): Array<{ version: number; name: string; appliedAt: string }> {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    INTEGER PRIMARY KEY,
      name       TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = new Set(
    (db.prepare(`SELECT version FROM schema_migrations`).all() as Array<{ version: number }>).map((r) => r.version)
  );

  for (const m of MIGRATIONS) {
    if (applied.has(m.version)) continue;
    m.up(db);
    db.prepare(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`)
      .run(m.version, m.name, new Date().toISOString());
  }

  return (db.prepare(`SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC`).all() as Array<{
    version: number;
    name: string;
    applied_at: string;
  }>).map((r) => ({ version: r.version, name: r.name, appliedAt: r.applied_at }));
}
