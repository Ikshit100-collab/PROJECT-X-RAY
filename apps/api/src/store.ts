import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { XRayConfig } from "./config.js";
import { runMigrations } from "./migrations.js";
import type { ExtIntelHistoryEntry, ExtIntelProviderId } from "./extintel/types.js";
import type {
  LabAuthorizationRecord,
  LabIsolationPolicy,
  LabObservationBundle,
  LabResourceLimits,
  LabSessionLogEntry,
  LabSessionRecord,
  LabSessionStatus,
} from "./lab/types.js";
import type {
  ArtifactKind,
  ArtifactRecord,
  CopilotMessage,
  DashboardOverview,
  EvidenceRecordSummary,
  FindingRecord,
  FindingSeverity,
  HistoryJobItem,
  JobRecord,
  JobStatus,
  LibraryIntelligenceItem,
  ProjectRecord,
  ProjectSummary,
  StringIntelligenceItem,
  UnknownRecord,
  UserProfile,
} from "./types.js";

/**
 * ACID local-first persistence layer powered by Node.js built-in SQLite (node:sqlite).
 * Full Evidence JSON payloads are stored on disk under data/evidence/<evidence_id>.json
 * while indexed summaries, relationships, jobs, findings, and unknowns live in SQLite.
 */
export class XRayStore {
  private readonly db: DatabaseSync;
  public appliedMigrations: Array<{ version: number; name: string; appliedAt: string }> = [];

  constructor(private readonly config: XRayConfig) {
    this.db = new DatabaseSync(config.dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.migrate();
    this.appliedMigrations = runMigrations(this.db);
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS projects (
        id              TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        description     TEXT NOT NULL DEFAULT '',
        target_type     TEXT NOT NULL,
        primary_sha256  TEXT,
        authorized_note TEXT NOT NULL DEFAULT 'Owner-authorized local analysis',
        created_at      TEXT NOT NULL,
        updated_at      TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS artifacts (
        id            TEXT PRIMARY KEY,
        project_id    TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        name          TEXT NOT NULL,
        sha256        TEXT NOT NULL,
        size_bytes    INTEGER NOT NULL,
        mime_type     TEXT NOT NULL DEFAULT 'application/octet-stream',
        detected_kind TEXT NOT NULL,
        local_path    TEXT NOT NULL,
        is_directory  INTEGER NOT NULL DEFAULT 0,
        source_mode   TEXT NOT NULL DEFAULT 'upload',
        created_at    TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS analysis_jobs (
        id           TEXT PRIMARY KEY,
        project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        artifact_id  TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
        tool_name    TEXT NOT NULL,
        args_json    TEXT NOT NULL DEFAULT '{}',
        status       TEXT NOT NULL,
        progress_pct INTEGER NOT NULL DEFAULT 0,
        stage        TEXT NOT NULL DEFAULT 'queued',
        evidence_id  TEXT,
        error_text   TEXT,
        duration_ms  INTEGER,
        created_at   TEXT NOT NULL,
        started_at   TEXT,
        finished_at  TEXT
      );

      CREATE TABLE IF NOT EXISTS evidence_records (
        evidence_id      TEXT PRIMARY KEY,
        project_id       TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        artifact_id      TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
        job_id           TEXT REFERENCES analysis_jobs(id) ON DELETE SET NULL,
        operation        TEXT NOT NULL,
        provider_id      TEXT,
        provider_name    TEXT,
        confidence       TEXT,
        authority        TEXT,
        subject_sha256   TEXT,
        summary_json     TEXT NOT NULL,
        limitations_json TEXT NOT NULL DEFAULT '[]',
        untrusted        INTEGER NOT NULL DEFAULT 1,
        created_at       TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS findings (
        id          TEXT PRIMARY KEY,
        project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id) ON DELETE CASCADE,
        rule_id     TEXT NOT NULL,
        title       TEXT NOT NULL,
        severity    TEXT NOT NULL,
        status      TEXT NOT NULL,
        observation TEXT NOT NULL,
        remediation TEXT NOT NULL DEFAULT '',
        location    TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS unknowns (
        id          TEXT PRIMARY KEY,
        project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        evidence_id TEXT REFERENCES evidence_records(evidence_id) ON DELETE SET NULL,
        description TEXT NOT NULL,
        reason      TEXT NOT NULL DEFAULT '',
        status      TEXT NOT NULL DEFAULT 'open',
        created_at  TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS copilot_messages (
        id                 TEXT PRIMARY KEY,
        project_id         TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        role               TEXT NOT NULL,
        mode               TEXT NOT NULL DEFAULT 'deterministic',
        content            TEXT NOT NULL,
        cited_evidence_ids TEXT NOT NULL DEFAULT '[]',
        created_at         TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id            TEXT PRIMARY KEY,
        email         TEXT UNIQUE NOT NULL,
        display_name  TEXT NOT NULL,
        role          TEXT NOT NULL DEFAULT 'Lead Researcher',
        organization  TEXT NOT NULL DEFAULT 'Local Intelligence Lab',
        password_hash TEXT NOT NULL,
        created_at    TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        token      TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS apk_analyses (
        id               TEXT PRIMARY KEY,
        project_id       TEXT REFERENCES projects(id) ON DELETE CASCADE,
        file_name        TEXT NOT NULL,
        package_name     TEXT,
        app_label        TEXT,
        version_name     TEXT,
        sha256           TEXT NOT NULL,
        sha1             TEXT NOT NULL,
        size_bytes       INTEGER NOT NULL,
        permission_count INTEGER NOT NULL DEFAULT 0,
        component_count  INTEGER NOT NULL DEFAULT 0,
        finding_count    INTEGER NOT NULL DEFAULT 0,
        result_json      TEXT NOT NULL,
        created_at       TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_apk_created ON apk_analyses(created_at DESC);

      CREATE TABLE IF NOT EXISTS static_analyses (
        id              TEXT PRIMARY KEY,
        apk_analysis_id TEXT REFERENCES apk_analyses(id) ON DELETE CASCADE,
        project_id      TEXT REFERENCES projects(id) ON DELETE CASCADE,
        target_name     TEXT NOT NULL,
        target_sha256   TEXT NOT NULL,
        dex_count       INTEGER NOT NULL DEFAULT 0,
        class_count     INTEGER NOT NULL DEFAULT 0,
        confirmed_count INTEGER NOT NULL DEFAULT 0,
        heuristic_count INTEGER NOT NULL DEFAULT 0,
        result_json     TEXT NOT NULL,
        created_at      TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_static_created ON static_analyses(created_at DESC);

      CREATE TABLE IF NOT EXISTS binary_analyses (
        id            TEXT PRIMARY KEY,
        project_id    TEXT REFERENCES projects(id) ON DELETE CASCADE,
        file_name     TEXT NOT NULL,
        local_path    TEXT NOT NULL,
        format        TEXT NOT NULL,
        architecture  TEXT NOT NULL,
        sha256        TEXT NOT NULL,
        size_bytes    INTEGER NOT NULL,
        section_count INTEGER NOT NULL DEFAULT 0,
        symbol_count  INTEGER NOT NULL DEFAULT 0,
        result_json   TEXT NOT NULL,
        created_at    TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_binary_created ON binary_analyses(created_at DESC);

      CREATE TABLE IF NOT EXISTS comparisons (
        id          TEXT PRIMARY KEY,
        kind        TEXT NOT NULL,
        left_name   TEXT NOT NULL,
        right_name  TEXT NOT NULL,
        result_json TEXT NOT NULL,
        created_at  TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_jobs_project ON analysis_jobs(project_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_evidence_project ON evidence_records(project_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, severity);
      CREATE INDEX IF NOT EXISTS idx_unknowns_project ON unknowns(project_id, status);
    `);
  }

  // --- Projects ---

  createProject(input: {
    name: string;
    description?: string;
    targetType: ArtifactKind;
    primarySha256?: string | null;
    authorizedNote?: string;
  }): ProjectRecord {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO projects (id, name, description, target_type, primary_sha256, authorized_note, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.name,
        input.description ?? "",
        input.targetType,
        input.primarySha256 ?? null,
        input.authorizedNote ?? "Owner-authorized local analysis",
        now,
        now
      );
    return this.getProject(id)!;
  }

  getProject(id: string): ProjectRecord | null {
    const row = this.db.prepare(`SELECT * FROM projects WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
    return row ? mapProject(row) : null;
  }

  touchProject(id: string, primarySha256?: string | null): void {
    const now = new Date().toISOString();
    if (primarySha256 !== undefined) {
      this.db
        .prepare(`UPDATE projects SET updated_at = ?, primary_sha256 = COALESCE(?, primary_sha256) WHERE id = ?`)
        .run(now, primarySha256, id);
    } else {
      this.db.prepare(`UPDATE projects SET updated_at = ? WHERE id = ?`).run(now, id);
    }
  }

  deleteProject(id: string): boolean {
    const info = this.db.prepare(`DELETE FROM projects WHERE id = ?`).run(id);
    return Number(info.changes) > 0;
  }

  listProjectSummaries(): ProjectSummary[] {
    const rows = this.db
      .prepare(
        `SELECT p.*,
          (SELECT COUNT(*) FROM artifacts a WHERE a.project_id = p.id) AS artifact_count,
          (SELECT COUNT(*) FROM analysis_jobs j WHERE j.project_id = p.id) AS job_count,
          (SELECT COUNT(*) FROM analysis_jobs j WHERE j.project_id = p.id AND j.status IN ('queued','running')) AS active_job_count,
          (SELECT COUNT(*) FROM evidence_records e WHERE e.project_id = p.id) AS evidence_count,
          (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id) AS finding_count,
          (SELECT COUNT(*) FROM unknowns u WHERE u.project_id = p.id AND u.status = 'open') AS open_unknown_count
         FROM projects p
         ORDER BY p.updated_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    return rows.map((row) => ({
      ...mapProject(row),
      artifactCount: Number(row.artifact_count ?? 0),
      jobCount: Number(row.job_count ?? 0),
      activeJobCount: Number(row.active_job_count ?? 0),
      evidenceCount: Number(row.evidence_count ?? 0),
      findingCount: Number(row.finding_count ?? 0),
      openUnknownCount: Number(row.open_unknown_count ?? 0),
    }));
  }

  // --- Artifacts ---

  createArtifact(input: {
    projectId: string;
    name: string;
    sha256: string;
    sizeBytes: number;
    mimeType: string;
    detectedKind: ArtifactKind;
    localPath: string;
    isDirectory: boolean;
    sourceMode: "upload" | "local-path";
  }): ArtifactRecord {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO artifacts (id, project_id, name, sha256, size_bytes, mime_type, detected_kind, local_path, is_directory, source_mode, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.projectId,
        input.name,
        input.sha256,
        input.sizeBytes,
        input.mimeType,
        input.detectedKind,
        input.localPath,
        input.isDirectory ? 1 : 0,
        input.sourceMode,
        now
      );
    this.touchProject(input.projectId, input.sha256);
    return this.getArtifact(id)!;
  }

  getArtifact(id: string): ArtifactRecord | null {
    const row = this.db.prepare(`SELECT * FROM artifacts WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
    return row ? mapArtifact(row) : null;
  }

  listArtifactsByProject(projectId: string): ArtifactRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM artifacts WHERE project_id = ? ORDER BY created_at DESC`)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map(mapArtifact);
  }

  // --- Jobs ---

  createJob(input: {
    projectId: string;
    artifactId: string;
    toolName: string;
    args: Record<string, unknown>;
  }): JobRecord {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO analysis_jobs (id, project_id, artifact_id, tool_name, args_json, status, progress_pct, stage, created_at)
         VALUES (?, ?, ?, ?, ?, 'queued', 0, 'queued', ?)`
      )
      .run(id, input.projectId, input.artifactId, input.toolName, JSON.stringify(input.args), now);
    this.touchProject(input.projectId);
    return this.getJob(id)!;
  }

  getJob(id: string): JobRecord | null {
    const row = this.db.prepare(`SELECT * FROM analysis_jobs WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
    return row ? mapJob(row) : null;
  }

  updateJob(
    id: string,
    patch: Partial<{
      status: JobStatus;
      progressPct: number;
      stage: string;
      evidenceId: string | null;
      errorText: string | null;
      durationMs: number | null;
      startedAt: string | null;
      finishedAt: string | null;
    }>
  ): JobRecord | null {
    const existing = this.getJob(id);
    if (!existing) return null;
    this.db
      .prepare(
        `UPDATE analysis_jobs
         SET status = ?, progress_pct = ?, stage = ?, evidence_id = ?, error_text = ?, duration_ms = ?, started_at = ?, finished_at = ?
         WHERE id = ?`
      )
      .run(
        patch.status ?? existing.status,
        patch.progressPct ?? existing.progressPct,
        patch.stage ?? existing.stage,
        patch.evidenceId !== undefined ? patch.evidenceId : existing.evidenceId,
        patch.errorText !== undefined ? patch.errorText : existing.errorText,
        patch.durationMs !== undefined ? patch.durationMs : existing.durationMs,
        patch.startedAt !== undefined ? patch.startedAt : existing.startedAt,
        patch.finishedAt !== undefined ? patch.finishedAt : existing.finishedAt,
        id
      );
    this.touchProject(existing.projectId);
    return this.getJob(id);
  }

  listJobsByProject(projectId: string): JobRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM analysis_jobs WHERE project_id = ? ORDER BY created_at ASC`)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map(mapJob);
  }

  listRecentJobs(limit = 12): JobRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM analysis_jobs ORDER BY created_at DESC LIMIT ?`)
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map(mapJob);
  }

  // --- Evidence ---

  saveEvidence(input: {
    evidenceId: string;
    projectId: string;
    artifactId: string | null;
    jobId: string | null;
    operation: string;
    providerId: string | null;
    providerName: string | null;
    confidence: string | null;
    authority: string | null;
    subjectSha256: string | null;
    summary: Record<string, unknown>;
    limitations: string[];
    untrusted: boolean;
    fullPayload: Record<string, unknown>;
  }): EvidenceRecordSummary {
    const safeId = input.evidenceId.replace(/[^a-zA-Z0-9._-]/g, "_");
    const fullPath = join(this.config.evidenceDir, `${safeId}.json`);
    writeFileSync(fullPath, JSON.stringify(input.fullPayload, null, 2), "utf8");

    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR REPLACE INTO evidence_records
          (evidence_id, project_id, artifact_id, job_id, operation, provider_id, provider_name, confidence, authority, subject_sha256, summary_json, limitations_json, untrusted, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        input.evidenceId,
        input.projectId,
        input.artifactId,
        input.jobId,
        input.operation,
        input.providerId,
        input.providerName,
        input.confidence,
        input.authority,
        input.subjectSha256,
        JSON.stringify(input.summary),
        JSON.stringify(input.limitations),
        input.untrusted ? 1 : 0,
        now
      );

    return this.getEvidenceSummary(input.evidenceId)!;
  }

  getEvidenceSummary(evidenceId: string): EvidenceRecordSummary | null {
    const row = this.db
      .prepare(`SELECT * FROM evidence_records WHERE evidence_id = ?`)
      .get(evidenceId) as Record<string, unknown> | undefined;
    return row ? mapEvidence(row) : null;
  }

  getEvidenceFullPayload(evidenceId: string): Record<string, unknown> | null {
    const safeId = evidenceId.replace(/[^a-zA-Z0-9._-]/g, "_");
    const fullPath = join(this.config.evidenceDir, `${safeId}.json`);
    if (!existsSync(fullPath)) return null;
    try {
      return JSON.parse(readFileSync(fullPath, "utf8")) as Record<string, unknown>;
    } catch {
      return null;
    }
  }

  listEvidenceByProject(projectId: string): EvidenceRecordSummary[] {
    const rows = this.db
      .prepare(`SELECT * FROM evidence_records WHERE project_id = ? ORDER BY created_at DESC`)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map(mapEvidence);
  }

  // --- Findings ---

  addFinding(input: {
    projectId: string;
    evidenceId: string;
    ruleId: string;
    title: string;
    severity: FindingSeverity;
    status: string;
    observation: string;
    remediation?: string;
    location?: string;
  }): FindingRecord {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO findings (id, project_id, evidence_id, rule_id, title, severity, status, observation, remediation, location, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.projectId,
        input.evidenceId,
        input.ruleId,
        input.title,
        input.severity,
        input.status,
        input.observation,
        input.remediation ?? "",
        input.location ?? "",
        now
      );
    return {
      id,
      projectId: input.projectId,
      evidenceId: input.evidenceId,
      ruleId: input.ruleId,
      title: input.title,
      severity: input.severity,
      status: input.status,
      observation: input.observation,
      remediation: input.remediation ?? "",
      location: input.location ?? "",
      createdAt: now,
    };
  }

  listFindingsByProject(projectId: string): FindingRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM findings WHERE project_id = ?
         ORDER BY CASE severity
           WHEN 'critical' THEN 1
           WHEN 'high' THEN 2
           WHEN 'medium' THEN 3
           WHEN 'low' THEN 4
           WHEN 'unknown' THEN 5
           ELSE 6
         END, created_at DESC`
      )
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map(mapFinding);
  }

  // --- Unknowns ---

  addUnknown(input: {
    projectId: string;
    evidenceId: string | null;
    description: string;
    reason?: string;
  }): UnknownRecord {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO unknowns (id, project_id, evidence_id, description, reason, status, created_at)
         VALUES (?, ?, ?, ?, ?, 'open', ?)`
      )
      .run(id, input.projectId, input.evidenceId, input.description, input.reason ?? "", now);
    return {
      id,
      projectId: input.projectId,
      evidenceId: input.evidenceId,
      description: input.description,
      reason: input.reason ?? "",
      status: "open",
      createdAt: now,
    };
  }

  updateUnknownStatus(id: string, status: "open" | "resolved" | "accepted"): UnknownRecord | null {
    this.db.prepare(`UPDATE unknowns SET status = ? WHERE id = ?`).run(status, id);
    const row = this.db.prepare(`SELECT * FROM unknowns WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
    return row ? mapUnknown(row) : null;
  }

  listUnknownsByProject(projectId: string): UnknownRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM unknowns WHERE project_id = ? ORDER BY created_at DESC`)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map(mapUnknown);
  }

  // --- Copilot Messages ---

  addCopilotMessage(input: {
    projectId: string;
    role: "user" | "assistant";
    mode: CopilotMessage["mode"];
    content: string;
    citedEvidenceIds: string[];
    metadata?: CopilotMessage["metadata"];
  }): CopilotMessage {
    const id = randomUUID();
    const now = new Date().toISOString();
    const metaJson = JSON.stringify(input.metadata ?? {});
    this.db
      .prepare(
        `INSERT INTO copilot_messages (id, project_id, role, mode, content, cited_evidence_ids, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, input.projectId, input.role, input.mode, input.content, JSON.stringify(input.citedEvidenceIds), metaJson, now);
    return {
      id,
      projectId: input.projectId,
      role: input.role,
      mode: input.mode,
      content: input.content,
      citedEvidenceIds: input.citedEvidenceIds,
      metadata: input.metadata ?? null,
      createdAt: now,
    };
  }

  listCopilotMessages(projectId: string): CopilotMessage[] {
    const rows = this.db
      .prepare(`SELECT * FROM copilot_messages WHERE project_id = ? ORDER BY created_at ASC`)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map((r) => {
      const parsedMeta = safeParseObj(r.metadata_json);
      return {
        id: String(r.id),
        projectId: String(r.project_id),
        role: r.role as "user" | "assistant",
        mode: r.mode as CopilotMessage["mode"],
        content: String(r.content),
        citedEvidenceIds: safeParseArray(r.cited_evidence_ids),
        metadata: Object.keys(parsedMeta).length > 0 ? (parsedMeta as unknown as CopilotMessage["metadata"]) : null,
        createdAt: String(r.created_at),
      };
    });
  }

  clearCopilotMessages(projectId: string): number {
    const info = this.db.prepare(`DELETE FROM copilot_messages WHERE project_id = ?`).run(projectId);
    return Number(info.changes);
  }

  listCopilotConversations(): Array<{
    projectId: string;
    projectName: string;
    targetType: string;
    messageCount: number;
    lastMessageAt: string;
    lastSnippet: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT p.id AS project_id, p.name AS project_name, p.target_type,
                COUNT(m.id) AS message_count,
                MAX(m.created_at) AS last_message_at,
                (SELECT content FROM copilot_messages m2 WHERE m2.project_id = p.id ORDER BY m2.created_at DESC LIMIT 1) AS last_snippet
         FROM copilot_messages m
         JOIN projects p ON p.id = m.project_id
         GROUP BY p.id
         ORDER BY last_message_at DESC
         LIMIT 30`
      )
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      projectId: String(r.project_id),
      projectName: String(r.project_name),
      targetType: String(r.target_type),
      messageCount: Number(r.message_count ?? 0),
      lastMessageAt: String(r.last_message_at),
      lastSnippet: String(r.last_snippet ?? "").replace(/\s+/g, " ").slice(0, 120),
    }));
  }

  getSetting(key: string): string | null {
    const row = this.db.prepare(`SELECT value FROM settings WHERE key = ?`).get(key) as { value: string } | undefined;
    return row ? row.value : null;
  }

  setSetting(key: string, value: string): void {
    this.db.prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`).run(key, value);
  }

  // --- X-RAY LAB Controlled Dynamic-Analysis Sessions ---

  createLabSession(input: {
    projectId: string | null;
    apkAnalysisId: string | null;
    targetName: string;
    targetSha256: string | null;
    ownerUserId: string | null;
    status: LabSessionStatus;
    runnerMode: LabSessionRecord["runnerMode"];
    executionAttempted: boolean;
    serverExecutionBlocked: boolean;
    authorization: LabAuthorizationRecord;
    isolationPolicy: LabIsolationPolicy;
    resourceLimits: LabResourceLimits;
    statusReason: string;
  }): LabSessionRecord {
    const id = `lab_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO lab_sessions (
          id, project_id, apk_analysis_id, target_name, target_sha256, owner_user_id,
          status, runner_mode, execution_attempted, server_execution_blocked,
          authorization_json, isolation_policy_json, resource_limits_json,
          remote_session_id, observations_json, environment_destroyed_at,
          destruction_status, destruction_receipt, status_reason, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 'not_created', NULL, ?, ?, ?)`
      )
      .run(
        id,
        input.projectId,
        input.apkAnalysisId,
        input.targetName,
        input.targetSha256,
        input.ownerUserId,
        input.status,
        input.runnerMode,
        input.executionAttempted ? 1 : 0,
        input.serverExecutionBlocked ? 1 : 0,
        JSON.stringify(input.authorization),
        JSON.stringify(input.isolationPolicy),
        JSON.stringify(input.resourceLimits),
        input.statusReason,
        now,
        now
      );
    return this.getLabSession(id)!;
  }

  getLabSession(id: string): LabSessionRecord | null {
    const row = this.db.prepare(`SELECT * FROM lab_sessions WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
    return row ? mapLabSession(row) : null;
  }

  listLabSessions(userId: string | null, isAdmin: boolean): LabSessionRecord[] {
    const rows = (isAdmin
      ? this.db.prepare(`SELECT * FROM lab_sessions ORDER BY created_at DESC LIMIT 100`).all()
      : userId
      ? this.db.prepare(`SELECT * FROM lab_sessions WHERE owner_user_id = ? OR owner_user_id IS NULL ORDER BY created_at DESC LIMIT 100`).all(userId)
      : this.db.prepare(`SELECT * FROM lab_sessions WHERE owner_user_id IS NULL ORDER BY created_at DESC LIMIT 100`).all()) as Array<Record<string, unknown>>;
    return rows.map(mapLabSession);
  }

  updateLabSession(
    id: string,
    patch: Partial<{
      status: LabSessionStatus;
      runnerMode: LabSessionRecord["runnerMode"];
      executionAttempted: boolean;
      serverExecutionBlocked: boolean;
      remoteSessionId: string | null;
      observations: LabObservationBundle | null;
      environmentDestroyedAt: string | null;
      destructionStatus: LabSessionRecord["destructionStatus"];
      destructionReceipt: string | null;
      statusReason: string;
    }>
  ): LabSessionRecord | null {
    const existing = this.getLabSession(id);
    if (!existing) return null;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE lab_sessions SET
          status = ?, runner_mode = ?, execution_attempted = ?, server_execution_blocked = ?,
          remote_session_id = ?, observations_json = ?, environment_destroyed_at = ?,
          destruction_status = ?, destruction_receipt = ?, status_reason = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(
        patch.status ?? existing.status,
        patch.runnerMode ?? existing.runnerMode,
        (patch.executionAttempted ?? existing.executionAttempted) ? 1 : 0,
        (patch.serverExecutionBlocked ?? existing.serverExecutionBlocked) ? 1 : 0,
        patch.remoteSessionId !== undefined ? patch.remoteSessionId : existing.remoteSessionId,
        patch.observations !== undefined ? (patch.observations ? JSON.stringify(patch.observations) : null) : (existing.observations ? JSON.stringify(existing.observations) : null),
        patch.environmentDestroyedAt !== undefined ? patch.environmentDestroyedAt : existing.environmentDestroyedAt,
        patch.destructionStatus ?? existing.destructionStatus,
        patch.destructionReceipt !== undefined ? patch.destructionReceipt : existing.destructionReceipt,
        patch.statusReason ?? existing.statusReason,
        now,
        id
      );
    return this.getLabSession(id);
  }

  deleteLabSession(id: string): boolean {
    return Number(this.db.prepare(`DELETE FROM lab_sessions WHERE id = ?`).run(id).changes) > 0;
  }

  addLabSessionLog(
    sessionId: string,
    level: LabSessionLogEntry["level"],
    category: string,
    message: string,
    detail: Record<string, unknown> = {}
  ): LabSessionLogEntry {
    const id = randomUUID();
    const timestamp = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO lab_session_logs (id, session_id, timestamp, level, category, message, detail_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, sessionId, timestamp, level, category, message.slice(0, 1000), JSON.stringify(detail));
    return { id, sessionId, timestamp, level, category, message, detail };
  }

  listLabSessionLogs(sessionId: string): LabSessionLogEntry[] {
    const rows = this.db
      .prepare(`SELECT * FROM lab_session_logs WHERE session_id = ? ORDER BY timestamp ASC LIMIT 500`)
      .all(sessionId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      sessionId: String(r.session_id),
      timestamp: String(r.timestamp),
      level: (r.level as LabSessionLogEntry["level"]) ?? "info",
      category: String(r.category),
      message: String(r.message),
      detail: safeParseObj(r.detail_json),
    }));
  }

  // --- External Intelligence Cache & History ---

  getExtIntelCache(cacheKey: string): { responseJson: string; sourceUrl: string; fetchedAt: string; expiresAt: string } | null {
    const row = this.db
      .prepare(`SELECT response_json, source_url, fetched_at, expires_at FROM external_intel_cache WHERE cache_key = ?`)
      .get(cacheKey) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      responseJson: String(row.response_json),
      sourceUrl: String(row.source_url ?? ""),
      fetchedAt: String(row.fetched_at),
      expiresAt: String(row.expires_at),
    };
  }

  saveExtIntelCache(input: {
    cacheKey: string;
    provider: ExtIntelProviderId;
    queryLabel: string;
    sourceUrl: string;
    confidenceLabel: string;
    responseJson: string;
    fetchedAt: string;
    expiresAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO external_intel_cache
          (cache_key, provider, query_label, source_url, confidence_label, response_json, fetched_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        input.cacheKey,
        input.provider,
        input.queryLabel,
        input.sourceUrl,
        input.confidenceLabel,
        input.responseJson,
        input.fetchedAt,
        input.expiresAt
      );
  }

  clearExtIntelCache(): number {
    return Number(this.db.prepare(`DELETE FROM external_intel_cache`).run().changes);
  }

  getExtIntelCacheStats(): { entries: number; historyCount: number } {
    const e = this.db.prepare(`SELECT COUNT(*) AS c FROM external_intel_cache`).get() as { c: number } | undefined;
    const h = this.db.prepare(`SELECT COUNT(*) AS c FROM external_intel_history`).get() as { c: number } | undefined;
    return { entries: Number(e?.c ?? 0), historyCount: Number(h?.c ?? 0) };
  }

  addExtIntelHistory(input: {
    projectId?: string | null;
    provider: ExtIntelProviderId;
    lookupType: string;
    query: string;
    status: string;
    matchCount: number;
    cached: boolean;
    sourceUrl: string;
    errorText?: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO external_intel_history
          (id, project_id, provider, lookup_type, query, status, match_count, cached, source_url, error_text, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        randomUUID(),
        input.projectId ?? null,
        input.provider,
        input.lookupType,
        input.query.slice(0, 200),
        input.status,
        input.matchCount,
        input.cached ? 1 : 0,
        input.sourceUrl,
        input.errorText ? input.errorText.slice(0, 400) : null,
        new Date().toISOString()
      );
  }

  listExtIntelHistory(limit = 80): ExtIntelHistoryEntry[] {
    const rows = this.db
      .prepare(`SELECT * FROM external_intel_history ORDER BY checked_at DESC LIMIT ?`)
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      projectId: r.project_id ? String(r.project_id) : null,
      provider: String(r.provider) as ExtIntelProviderId,
      lookupType: String(r.lookup_type),
      query: String(r.query),
      status: String(r.status),
      matchCount: Number(r.match_count ?? 0),
      cached: Number(r.cached) === 1,
      sourceUrl: String(r.source_url ?? ""),
      errorText: r.error_text ? String(r.error_text) : null,
      checkedAt: String(r.checked_at),
    }));
  }

  // --- Users, Sessions & Profile ---

  registerUser(input: {
    email: string;
    password: string;
    displayName: string;
    organization?: string;
  }): { user: UserProfile & { accessRole: "admin" | "analyst" | "viewer" }; token: string } {
    const email = input.email.trim().toLowerCase();
    const existing = this.db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
    if (existing) throw new Error("An account with this email already exists.");

    const userCount = Number(
      ((this.db.prepare(`SELECT COUNT(*) AS c FROM users`).get() as { c: number })?.c) ?? 0
    );
    const accessRole: "admin" | "analyst" = userCount === 0 ? "admin" : "analyst";

    const id = randomUUID();
    const salt = randomBytes(16).toString("hex");
    const derived = scryptSync(input.password, salt, 64).toString("hex");
    const passwordHash = `${salt}:${derived}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO users (id, email, display_name, role, access_role, organization, password_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        email,
        input.displayName.trim(),
        accessRole === "admin" ? "Platform Administrator" : "Security Analyst",
        accessRole,
        (input.organization ?? "Local Intelligence Lab").trim(),
        passwordHash,
        now
      );

    const token = this.createSession(id);
    return {
      user: {
        id,
        email,
        displayName: input.displayName.trim(),
        role: accessRole === "admin" ? "Platform Administrator" : "Security Analyst",
        accessRole,
        organization: (input.organization ?? "Local Intelligence Lab").trim(),
        createdAt: now,
      },
      token,
    };
  }

  loginUser(
    emailRaw: string,
    password: string
  ): { user: UserProfile & { accessRole: "admin" | "analyst" | "viewer" }; token: string } | null {
    const email = emailRaw.trim().toLowerCase();
    const row = this.db.prepare(`SELECT * FROM users WHERE email = ?`).get(email) as Record<string, unknown> | undefined;
    if (!row) return null;

    const stored = String(row.password_hash);
    const [salt, hex] = stored.split(":");
    if (!salt || !hex) return null;
    const expected = Buffer.from(hex, "hex");
    const actual = scryptSync(password, salt, 64);
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
      return null;
    }

    const token = this.createSession(String(row.id));
    return { user: mapUserWithRole(row), token };
  }

  private createSession(userId: string): string {
    const token = randomBytes(32).toString("hex");
    const now = new Date();
    const expires = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
    this.db
      .prepare(`INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`)
      .run(token, userId, now.toISOString(), expires.toISOString());
    return token;
  }

  getUserByToken(token: string | null | undefined): (UserProfile & { accessRole: "admin" | "analyst" | "viewer" }) | null {
    if (!token) return null;
    const row = this.db
      .prepare(
        `SELECT u.*, s.expires_at FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token = ?`
      )
      .get(token) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (new Date(String(row.expires_at)).getTime() < Date.now()) {
      this.deleteSession(token);
      return null;
    }
    return mapUserWithRole(row);
  }

  listAllUsers(): Array<UserProfile & { accessRole: "admin" | "analyst" | "viewer" }> {
    const rows = this.db.prepare(`SELECT * FROM users ORDER BY created_at ASC`).all() as Array<Record<string, unknown>>;
    return rows.map(mapUserWithRole);
  }

  updateUserRole(userId: string, accessRole: "admin" | "analyst" | "viewer"): boolean {
    const info = this.db.prepare(`UPDATE users SET access_role = ? WHERE id = ?`).run(accessRole, userId);
    return Number(info.changes) > 0;
  }

  updateUserProfile(userId: string, displayName: string, organization: string): (UserProfile & { accessRole: "admin" | "analyst" | "viewer" }) | null {
    this.db.prepare(`UPDATE users SET display_name = ?, organization = ? WHERE id = ?`).run(displayName, organization, userId);
    const row = this.db.prepare(`SELECT * FROM users WHERE id = ?`).get(userId) as Record<string, unknown> | undefined;
    return row ? mapUserWithRole(row) : null;
  }

  // --- Multi-User Ownership, Renaming, Notes, Saved Reports, Settings & Audit Logs ---

  setProjectOwner(projectId: string, ownerUserId: string): void {
    this.db.prepare(`UPDATE projects SET owner_user_id = ? WHERE id = ?`).run(ownerUserId, projectId);
  }

  getProjectOwner(projectId: string): string | null {
    const row = this.db.prepare(`SELECT owner_user_id FROM projects WHERE id = ?`).get(projectId) as
      | { owner_user_id: string | null }
      | undefined;
    return row?.owner_user_id ?? null;
  }

  renameProject(projectId: string, name: string, description: string): ProjectRecord | null {
    this.db
      .prepare(`UPDATE projects SET name = ?, description = ?, updated_at = ? WHERE id = ?`)
      .run(name, description, new Date().toISOString(), projectId);
    return this.getProject(projectId);
  }

  listProjectSummariesForUser(userId: string | null, isAdmin: boolean): ProjectSummary[] {
    const all = this.listProjectSummaries();
    if (isAdmin) return all;
    if (!userId) return all.filter((p) => !this.getProjectOwner(p.id));
    return all.filter((p) => {
      const owner = this.getProjectOwner(p.id);
      return owner === userId;
    });
  }

  addInvestigationNote(projectId: string, userId: string | null, author: string, content: string) {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO investigation_notes (id, project_id, user_id, author, content, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, projectId, userId, author, content, now, now);
    return { id, projectId, userId, author, content, createdAt: now, updatedAt: now };
  }

  listInvestigationNotes(projectId: string) {
    const rows = this.db
      .prepare(`SELECT * FROM investigation_notes WHERE project_id = ? ORDER BY created_at DESC`)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      projectId: String(r.project_id),
      userId: r.user_id ? String(r.user_id) : null,
      author: String(r.author),
      content: String(r.content),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  deleteInvestigationNote(noteId: string, userId: string, isAdmin: boolean): boolean {
    const row = this.db.prepare(`SELECT user_id, project_id FROM investigation_notes WHERE id = ?`).get(noteId) as
      | { user_id: string | null; project_id: string }
      | undefined;
    if (!row) return false;
    if (!isAdmin && row.user_id !== userId) return false;
    const info = this.db.prepare(`DELETE FROM investigation_notes WHERE id = ?`).run(noteId);
    return Number(info.changes) > 0;
  }

  saveStoredReport(input: {
    projectId: string | null;
    ownerUserId: string | null;
    reportType: string;
    format: string;
    title: string;
    reproducibleDigest: string;
    contentText: string;
  }) {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO saved_reports (id, project_id, owner_user_id, report_type, format, title, reproducible_digest, content_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, input.projectId, input.ownerUserId, input.reportType, input.format, input.title, input.reproducibleDigest, input.contentText, now);
    return { id, ...input, createdAt: now };
  }

  listStoredReports(userId: string | null, isAdmin: boolean) {
    const rows = (isAdmin
      ? this.db.prepare(`SELECT id, project_id, owner_user_id, report_type, format, title, reproducible_digest, created_at FROM saved_reports ORDER BY created_at DESC LIMIT 100`).all()
      : this.db.prepare(`SELECT id, project_id, owner_user_id, report_type, format, title, reproducible_digest, created_at FROM saved_reports WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 100`).all(userId ?? "")) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      projectId: r.project_id ? String(r.project_id) : null,
      ownerUserId: r.owner_user_id ? String(r.owner_user_id) : null,
      reportType: String(r.report_type),
      format: String(r.format),
      title: String(r.title),
      reproducibleDigest: String(r.reproducible_digest),
      createdAt: String(r.created_at),
    }));
  }

  getStoredReport(id: string) {
    const row = this.db.prepare(`SELECT * FROM saved_reports WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      projectId: row.project_id ? String(row.project_id) : null,
      ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
      reportType: String(row.report_type),
      format: String(row.format),
      title: String(row.title),
      reproducibleDigest: String(row.reproducible_digest),
      contentText: String(row.content_text),
      createdAt: String(row.created_at),
    };
  }

  deleteStoredReport(id: string, userId: string, isAdmin: boolean): boolean {
    const row = this.db.prepare(`SELECT owner_user_id FROM saved_reports WHERE id = ?`).get(id) as { owner_user_id: string | null } | undefined;
    if (!row) return false;
    if (!isAdmin && row.owner_user_id !== userId) return false;
    return Number(this.db.prepare(`DELETE FROM saved_reports WHERE id = ?`).run(id).changes) > 0;
  }

  getUserSettings(userId: string) {
    const row = this.db.prepare(`SELECT * FROM user_settings WHERE user_id = ?`).get(userId) as Record<string, unknown> | undefined;
    if (!row) {
      return {
        userId,
        retentionDays: 30,
        defaultReportFormat: "pdf",
        autoDeleteUploads: true,
        updatedAt: new Date().toISOString(),
      };
    }
    return {
      userId,
      retentionDays: Number(row.retention_days ?? 30),
      defaultReportFormat: String(row.default_report_format ?? "pdf"),
      autoDeleteUploads: Number(row.auto_delete_uploads) === 1,
      updatedAt: String(row.updated_at),
    };
  }

  saveUserSettings(input: { userId: string; retentionDays: number; defaultReportFormat: string; autoDeleteUploads: boolean }) {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR REPLACE INTO user_settings (user_id, retention_days, default_report_format, auto_delete_uploads, updated_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(input.userId, input.retentionDays, input.defaultReportFormat, input.autoDeleteUploads ? 1 : 0, now);
    return { ...input, updatedAt: now };
  }

  logAudit(input: {
    userId?: string | null;
    userEmail?: string | null;
    action: string;
    resourceType: string;
    resourceId?: string | null;
    ipAddress?: string | null;
    detail?: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO audit_logs (id, user_id, user_email, action, resource_type, resource_id, ip_address, detail, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        randomUUID(),
        input.userId ?? null,
        input.userEmail ?? null,
        input.action,
        input.resourceType,
        input.resourceId ?? null,
        input.ipAddress ?? null,
        (input.detail ?? "").slice(0, 400),
        new Date().toISOString()
      );
  }

  listAuditLogs(userId: string | null, isAdmin: boolean, limit = 100) {
    const rows = (isAdmin
      ? this.db.prepare(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?`).all(limit)
      : this.db.prepare(`SELECT * FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`).all(userId ?? "", limit)) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      userId: r.user_id ? String(r.user_id) : null,
      userEmail: r.user_email ? String(r.user_email) : null,
      action: String(r.action),
      resourceType: String(r.resource_type),
      resourceId: r.resource_id ? String(r.resource_id) : null,
      ipAddress: r.ip_address ? String(r.ip_address) : null,
      detail: String(r.detail ?? ""),
      createdAt: String(r.created_at),
    }));
  }

  deleteUserData(userId: string, deleteAccount: boolean): { projectsDeleted: number; reportsDeleted: number; accountDeleted: boolean } {
    const projectsDeleted = Number(this.db.prepare(`DELETE FROM projects WHERE owner_user_id = ?`).run(userId).changes);
    const reportsDeleted = Number(this.db.prepare(`DELETE FROM saved_reports WHERE owner_user_id = ?`).run(userId).changes);
    let accountDeleted = false;
    if (deleteAccount) {
      this.db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(userId);
      accountDeleted = Number(this.db.prepare(`DELETE FROM users WHERE id = ?`).run(userId).changes) > 0;
    }
    return { projectsDeleted, reportsDeleted, accountDeleted };
  }

  deleteSession(token: string): void {
    this.db.prepare(`DELETE FROM sessions WHERE token = ?`).run(token);
  }

  getWorkspaceProfile(): { displayName: string; email: string; role: string; organization: string; retentionDays: number } {
    const row = this.db.prepare(`SELECT value FROM settings WHERE key = 'workspace_profile'`).get() as
      | { value: string }
      | undefined;
    if (row) {
      try {
        return JSON.parse(row.value) as {
          displayName: string;
          email: string;
          role: string;
          organization: string;
          retentionDays: number;
        };
      } catch {
        // fall through
      }
    }
    return {
      displayName: "Local Lab Operator",
      email: "operator@local.xray",
      role: "Lead Researcher",
      organization: "Project X-Ray Lab",
      retentionDays: 90,
    };
  }

  saveWorkspaceProfile(patch: {
    displayName: string;
    email: string;
    role: string;
    organization: string;
    retentionDays: number;
  }): typeof patch {
    this.db
      .prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES ('workspace_profile', ?)`)
      .run(JSON.stringify(patch));
    return patch;
  }

  // --- APK Intelligence Persistence ---

  saveApkAnalysis(result: {
    id: string;
    projectId: string | null;
    file: { name: string; sha256: string; sha1: string; sizeBytes: number };
    app: { packageName: string | null; label: string | null; versionName: string | null };
    permissions: unknown[];
    components: { totals: { all: number } };
    findings: unknown[];
    analyzedAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO apk_analyses
          (id, project_id, file_name, package_name, app_label, version_name, sha256, sha1, size_bytes, permission_count, component_count, finding_count, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        result.id,
        result.projectId,
        result.file.name,
        result.app.packageName,
        result.app.label,
        result.app.versionName,
        result.file.sha256,
        result.file.sha1,
        result.file.sizeBytes,
        result.permissions.length,
        result.components.totals.all,
        result.findings.length,
        JSON.stringify(result),
        result.analyzedAt
      );
  }

  listApkAnalyses(): Array<{
    id: string;
    projectId: string | null;
    fileName: string;
    packageName: string | null;
    appLabel: string | null;
    versionName: string | null;
    sha256: string;
    sha1: string;
    sizeBytes: number;
    permissionCount: number;
    componentCount: number;
    findingCount: number;
    createdAt: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT id, project_id, file_name, package_name, app_label, version_name, sha256, sha1, size_bytes, permission_count, component_count, finding_count, created_at
         FROM apk_analyses ORDER BY created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      projectId: r.project_id ? String(r.project_id) : null,
      fileName: String(r.file_name),
      packageName: r.package_name ? String(r.package_name) : null,
      appLabel: r.app_label ? String(r.app_label) : null,
      versionName: r.version_name ? String(r.version_name) : null,
      sha256: String(r.sha256),
      sha1: String(r.sha1),
      sizeBytes: Number(r.size_bytes ?? 0),
      permissionCount: Number(r.permission_count ?? 0),
      componentCount: Number(r.component_count ?? 0),
      findingCount: Number(r.finding_count ?? 0),
      createdAt: String(r.created_at),
    }));
  }

  getApkAnalysis(id: string): Record<string, unknown> | null {
    const row = this.db
      .prepare(`SELECT result_json FROM apk_analyses WHERE id = ?`)
      .get(id) as { result_json: string } | undefined;
    if (!row) return null;
    try {
      return JSON.parse(row.result_json) as Record<string, unknown>;
    } catch {
      return null;
    }
  }

  listAllApkPermissions(): Array<{
    permission: string;
    projectId: string;
    projectName: string;
    evidenceId: string;
    source: string;
    riskNote: string;
  }> {
    const rows = this.db
      .prepare(`SELECT id, project_id, file_name, package_name, result_json FROM apk_analyses ORDER BY created_at DESC`)
      .all() as Array<Record<string, unknown>>;
    const out: Array<{
      permission: string;
      projectId: string;
      projectName: string;
      evidenceId: string;
      source: string;
      riskNote: string;
    }> = [];
    for (const r of rows) {
      try {
        const parsed = JSON.parse(String(r.result_json)) as {
          permissions?: Array<{ name: string; riskLevel: string; description: string }>;
        };
        for (const p of parsed.permissions ?? []) {
          out.push({
            permission: p.name,
            projectId: String(r.project_id ?? r.id),
            projectName: String(r.package_name ?? r.file_name),
            evidenceId: String(r.id),
            source: `AndroidManifest.xml (${p.riskLevel})`,
            riskNote: p.description,
          });
        }
      } catch {
        // Ignore malformed rows
      }
    }
    return out;
  }

  // --- Advanced Static Analysis Persistence ---

  saveStaticAnalysis(result: {
    id: string;
    apkAnalysisId: string | null;
    projectId: string | null;
    targetName: string;
    targetSha256: string;
    dexFiles: unknown[];
    classesTotal: number;
    counts: { confirmedFindings: number; heuristicFindings: number };
    analyzedAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO static_analyses
          (id, apk_analysis_id, project_id, target_name, target_sha256, dex_count, class_count, confirmed_count, heuristic_count, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        result.id,
        result.apkAnalysisId,
        result.projectId,
        result.targetName,
        result.targetSha256,
        result.dexFiles.length,
        result.classesTotal,
        result.counts.confirmedFindings,
        result.counts.heuristicFindings,
        JSON.stringify(result),
        result.analyzedAt
      );
  }

  listStaticAnalyses(): Array<{
    id: string;
    apkAnalysisId: string | null;
    projectId: string | null;
    targetName: string;
    targetSha256: string;
    dexCount: number;
    classCount: number;
    confirmedCount: number;
    heuristicCount: number;
    createdAt: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT id, apk_analysis_id, project_id, target_name, target_sha256, dex_count, class_count, confirmed_count, heuristic_count, created_at
         FROM static_analyses ORDER BY created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      apkAnalysisId: r.apk_analysis_id ? String(r.apk_analysis_id) : null,
      projectId: r.project_id ? String(r.project_id) : null,
      targetName: String(r.target_name),
      targetSha256: String(r.target_sha256),
      dexCount: Number(r.dex_count ?? 0),
      classCount: Number(r.class_count ?? 0),
      confirmedCount: Number(r.confirmed_count ?? 0),
      heuristicCount: Number(r.heuristic_count ?? 0),
      createdAt: String(r.created_at),
    }));
  }

  getStaticAnalysis(id: string): Record<string, unknown> | null {
    const row = this.db
      .prepare(`SELECT result_json FROM static_analyses WHERE id = ?`)
      .get(id) as { result_json: string } | undefined;
    if (!row) return null;
    try {
      return JSON.parse(row.result_json) as Record<string, unknown>;
    } catch {
      return null;
    }
  }

  // --- Binary Intelligence Persistence ---

  saveBinaryAnalysis(
    result: {
      id: string;
      projectId: string | null;
      file: { name: string; sha256: string; sizeBytes: number };
      format: string;
      architecture: string;
      sections: unknown[];
      symbolsTotal: number;
      analyzedAt: string;
    },
    localPath: string
  ): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO binary_analyses
          (id, project_id, file_name, local_path, format, architecture, sha256, size_bytes, section_count, symbol_count, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        result.id,
        result.projectId,
        result.file.name,
        localPath,
        result.format,
        result.architecture,
        result.file.sha256,
        result.file.sizeBytes,
        result.sections.length,
        result.symbolsTotal,
        JSON.stringify(result),
        result.analyzedAt
      );
  }

  listBinaryAnalyses(): Array<{
    id: string;
    projectId: string | null;
    fileName: string;
    format: string;
    architecture: string;
    sha256: string;
    sizeBytes: number;
    sectionCount: number;
    symbolCount: number;
    createdAt: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT id, project_id, file_name, format, architecture, sha256, size_bytes, section_count, symbol_count, created_at
         FROM binary_analyses ORDER BY created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      projectId: r.project_id ? String(r.project_id) : null,
      fileName: String(r.file_name),
      format: String(r.format),
      architecture: String(r.architecture),
      sha256: String(r.sha256),
      sizeBytes: Number(r.size_bytes ?? 0),
      sectionCount: Number(r.section_count ?? 0),
      symbolCount: Number(r.symbol_count ?? 0),
      createdAt: String(r.created_at),
    }));
  }

  getBinaryAnalysis(id: string): { result: Record<string, unknown>; localPath: string } | null {
    const row = this.db
      .prepare(`SELECT result_json, local_path FROM binary_analyses WHERE id = ?`)
      .get(id) as { result_json: string; local_path: string } | undefined;
    if (!row) return null;
    try {
      return { result: JSON.parse(row.result_json) as Record<string, unknown>, localPath: row.local_path };
    } catch {
      return null;
    }
  }

  // --- Software Comparison Persistence ---

  saveComparison(result: {
    id: string;
    kind: string;
    left: { name: string };
    right: { name: string };
    createdAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO comparisons (id, kind, left_name, right_name, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(result.id, result.kind, result.left.name, result.right.name, JSON.stringify(result), result.createdAt);
  }

  listComparisons(): Array<{ id: string; kind: string; leftName: string; rightName: string; createdAt: string }> {
    const rows = this.db
      .prepare(`SELECT id, kind, left_name, right_name, created_at FROM comparisons ORDER BY created_at DESC LIMIT 50`)
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      kind: String(r.kind),
      leftName: String(r.left_name),
      rightName: String(r.right_name),
      createdAt: String(r.created_at),
    }));
  }

  getComparison(id: string): Record<string, unknown> | null {
    const row = this.db.prepare(`SELECT result_json FROM comparisons WHERE id = ?`).get(id) as
      | { result_json: string }
      | undefined;
    if (!row) return null;
    try {
      return JSON.parse(row.result_json) as Record<string, unknown>;
    } catch {
      return null;
    }
  }

  // --- Cross-Project History & Intelligence ---

  listAllHistory(limit = 100): HistoryJobItem[] {
    const rows = this.db
      .prepare(
        `SELECT j.*, p.name AS project_name, p.target_type AS target_type
         FROM analysis_jobs j
         JOIN projects p ON p.id = j.project_id
         ORDER BY j.created_at DESC
         LIMIT ?`
      )
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      ...mapJob(row),
      projectName: String(row.project_name),
      targetType: row.target_type as ArtifactKind,
    }));
  }

  listAllStringIntelligence(query?: string, category?: string, limit = 300): StringIntelligenceItem[] {
    const rows = this.db
      .prepare(
        `SELECT e.evidence_id, e.project_id, e.summary_json, p.name AS project_name
         FROM evidence_records e
         JOIN projects p ON p.id = e.project_id
         WHERE e.operation = 'inspect_file_strings'
         ORDER BY e.created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const q = (query ?? "").trim().toLowerCase();
    const out: StringIntelligenceItem[] = [];

    for (const row of rows) {
      const summary = safeParseObj(row.summary_json);
      const sample = Array.isArray(summary.sample_strings)
        ? (summary.sample_strings as Array<Record<string, unknown>>)
        : [];
      for (const s of sample) {
        const value = String(s.value ?? "");
        if (!value) continue;
        const cat = classifyString(value);
        if (category && category !== "all" && cat !== category) continue;
        if (q && !value.toLowerCase().includes(q) && !String(row.project_name).toLowerCase().includes(q)) continue;
        out.push({
          projectId: String(row.project_id),
          projectName: String(row.project_name),
          evidenceId: String(row.evidence_id),
          offset: Number(s.offset ?? 0),
          encoding: String(s.encoding ?? "utf-8"),
          value,
          category: cat,
        });
        if (out.length >= limit) return out;
      }
    }
    return out;
  }

  listAllLibraryIntelligence(): LibraryIntelligenceItem[] {
    const rows = this.db
      .prepare(
        `SELECT e.evidence_id, e.project_id, e.operation, e.summary_json, p.name AS project_name
         FROM evidence_records e
         JOIN projects p ON p.id = e.project_id
         WHERE e.operation IN ('inspect_pe_imports', 'identify_native_toolchain', 'inspect_file_strings')
         ORDER BY e.created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const items: LibraryIntelligenceItem[] = [];
    const seen = new Set<string>();

    for (const row of rows) {
      const op = String(row.operation);
      const summary = safeParseObj(row.summary_json);
      const projectId = String(row.project_id);
      const projectName = String(row.project_name);
      const evidenceId = String(row.evidence_id);

      if (op === "inspect_pe_imports") {
        const dlls = Array.isArray(summary.dlls) ? (summary.dlls as Array<Record<string, unknown>>) : [];
        for (const d of dlls) {
          const name = String(d.name ?? d.dll ?? "");
          if (!name) continue;
          const key = `${projectId}:dll:${name.toLowerCase()}`;
          if (seen.has(key)) continue;
          seen.add(key);
          items.push({
            name,
            kind: "pe-dll",
            detail: `${String(d.function_count ?? d.functions ?? "?")} imported functions${d.delay_load ? " (delay-load)" : ""}`,
            projectId,
            projectName,
            evidenceId,
          });
        }
      } else if (op === "identify_native_toolchain") {
        const detected = summary.detected_toolchain ?? summary.verdict ?? summary.language;
        if (detected && String(detected).toLowerCase() !== "unknown") {
          items.push({
            name: String(detected),
            kind: "toolchain",
            detail: "Detected from binary runtime/compiler markers",
            projectId,
            projectName,
            evidenceId,
          });
        }
      } else if (op === "inspect_file_strings") {
        const sample = Array.isArray(summary.sample_strings)
          ? (summary.sample_strings as Array<Record<string, unknown>>)
          : [];
        for (const s of sample) {
          const val = String(s.value ?? "");
          // Match real ES/CJS import/require declarations or package.json name/engine strings
          const importMatch = /(?:from|require\()\s*['"]([^'"]{2,80})['"]/.exec(val);
          if (importMatch?.[1]) {
            const name = importMatch[1];
            const key = `${projectId}:pkg:${name}`;
            if (!seen.has(key)) {
              seen.add(key);
              items.push({
                name,
                kind: "package-string",
                detail: "Referenced in source/script import string",
                projectId,
                projectName,
                evidenceId,
              });
            }
          }
          const nodeMatch = /"node":\s*"([^"]+)"/.exec(val);
          if (nodeMatch?.[1]) {
            const key = `${projectId}:node:${nodeMatch[1]}`;
            if (!seen.has(key)) {
              seen.add(key);
              items.push({
                name: `node (${nodeMatch[1]})`,
                kind: "package-string",
                detail: "Declared runtime engine constraint",
                projectId,
                projectName,
                evidenceId,
              });
            }
          }
        }
      }
    }
    return items;
  }

  // --- Overview ---

  getOverview(): DashboardOverview {
    const scalar = (sql: string): number => {
      const row = this.db.prepare(sql).get() as Record<string, unknown> | undefined;
      return Number(row ? Object.values(row)[0] : 0);
    };

    const findingsBySeverityRows = this.db
      .prepare(`SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity`)
      .all() as Array<Record<string, unknown>>;

    const artifactsByKindRows = this.db
      .prepare(`SELECT detected_kind AS kind, COUNT(*) AS count FROM artifacts GROUP BY detected_kind`)
      .all() as Array<Record<string, unknown>>;

    return {
      totals: {
        projects: scalar(`SELECT COUNT(*) FROM projects`),
        artifacts: scalar(`SELECT COUNT(*) FROM artifacts`),
        jobs: scalar(`SELECT COUNT(*) FROM analysis_jobs`),
        runningJobs: scalar(`SELECT COUNT(*) FROM analysis_jobs WHERE status IN ('queued','running')`),
        evidence: scalar(`SELECT COUNT(*) FROM evidence_records`),
        findings: scalar(`SELECT COUNT(*) FROM findings`),
        highFindings: scalar(`SELECT COUNT(*) FROM findings WHERE severity IN ('critical','high')`),
        openUnknowns: scalar(`SELECT COUNT(*) FROM unknowns WHERE status = 'open'`),
      },
      findingsBySeverity: findingsBySeverityRows.map((r) => ({
        severity: String(r.severity),
        count: Number(r.count),
      })),
      artifactsByKind: artifactsByKindRows.map((r) => ({
        kind: String(r.kind),
        count: Number(r.count),
      })),
      recentJobs: this.listRecentJobs(10),
      recentProjects: this.listProjectSummaries().slice(0, 6),
    };
  }

  close(): void {
    this.db.close();
  }
}

function safeParseObj(raw: unknown): Record<string, unknown> {
  if (typeof raw !== "string") return {};
  try {
    const v = JSON.parse(raw);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function safeParseArray(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.map(String) : [];
  } catch {
    return [];
  }
}

function mapProject(row: Record<string, unknown>): ProjectRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    description: String(row.description ?? ""),
    targetType: row.target_type as ArtifactKind,
    primarySha256: row.primary_sha256 ? String(row.primary_sha256) : null,
    authorizedNote: String(row.authorized_note ?? ""),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapArtifact(row: Record<string, unknown>): ArtifactRecord {
  return {
    id: String(row.id),
    projectId: String(row.project_id),
    name: String(row.name),
    sha256: String(row.sha256),
    sizeBytes: Number(row.size_bytes ?? 0),
    mimeType: String(row.mime_type ?? "application/octet-stream"),
    detectedKind: row.detected_kind as ArtifactKind,
    localPath: String(row.local_path),
    isDirectory: Number(row.is_directory) === 1,
    sourceMode: row.source_mode === "local-path" ? "local-path" : "upload",
    createdAt: String(row.created_at),
  };
}

function mapJob(row: Record<string, unknown>): JobRecord {
  return {
    id: String(row.id),
    projectId: String(row.project_id),
    artifactId: String(row.artifact_id),
    toolName: String(row.tool_name),
    args: safeParseObj(row.args_json),
    status: row.status as JobStatus,
    progressPct: Number(row.progress_pct ?? 0),
    stage: String(row.stage ?? "queued"),
    evidenceId: row.evidence_id ? String(row.evidence_id) : null,
    errorText: row.error_text ? String(row.error_text) : null,
    durationMs: row.duration_ms !== null && row.duration_ms !== undefined ? Number(row.duration_ms) : null,
    createdAt: String(row.created_at),
    startedAt: row.started_at ? String(row.started_at) : null,
    finishedAt: row.finished_at ? String(row.finished_at) : null,
  };
}

function mapEvidence(row: Record<string, unknown>): EvidenceRecordSummary {
  return {
    evidenceId: String(row.evidence_id),
    projectId: String(row.project_id),
    artifactId: row.artifact_id ? String(row.artifact_id) : null,
    jobId: row.job_id ? String(row.job_id) : null,
    operation: String(row.operation),
    providerId: row.provider_id ? String(row.provider_id) : null,
    providerName: row.provider_name ? String(row.provider_name) : null,
    confidence: row.confidence ? String(row.confidence) : null,
    authority: row.authority ? String(row.authority) : null,
    subjectSha256: row.subject_sha256 ? String(row.subject_sha256) : null,
    summary: safeParseObj(row.summary_json),
    limitations: safeParseArray(row.limitations_json),
    untrusted: Number(row.untrusted) === 1,
    createdAt: String(row.created_at),
  };
}

function mapFinding(row: Record<string, unknown>): FindingRecord {
  return {
    id: String(row.id),
    projectId: String(row.project_id),
    evidenceId: String(row.evidence_id),
    ruleId: String(row.rule_id),
    title: String(row.title),
    severity: row.severity as FindingSeverity,
    status: String(row.status),
    observation: String(row.observation),
    remediation: String(row.remediation ?? ""),
    location: String(row.location ?? ""),
    createdAt: String(row.created_at),
  };
}

function mapUnknown(row: Record<string, unknown>): UnknownRecord {
  return {
    id: String(row.id),
    projectId: String(row.project_id),
    evidenceId: row.evidence_id ? String(row.evidence_id) : null,
    description: String(row.description),
    reason: String(row.reason ?? ""),
    status: row.status as UnknownRecord["status"],
    createdAt: String(row.created_at),
  };
}

function mapUserWithRole(row: Record<string, unknown>): UserProfile & { accessRole: "admin" | "analyst" | "viewer" } {
  const raw = String(row.access_role ?? "analyst");
  const accessRole: "admin" | "analyst" | "viewer" =
    raw === "admin" || raw === "viewer" ? raw : "analyst";
  return {
    id: String(row.id),
    email: String(row.email),
    displayName: String(row.display_name),
    role: String(row.role ?? "Security Analyst"),
    accessRole,
    organization: String(row.organization ?? "Local Intelligence Lab"),
    createdAt: String(row.created_at),
  };
}

function mapLabSession(row: Record<string, unknown>): LabSessionRecord {
  const obsRaw = row.observations_json ? safeParseObj(row.observations_json) : null;
  return {
    id: String(row.id),
    projectId: row.project_id ? String(row.project_id) : null,
    apkAnalysisId: row.apk_analysis_id ? String(row.apk_analysis_id) : null,
    targetName: String(row.target_name),
    targetSha256: row.target_sha256 ? String(row.target_sha256) : null,
    ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
    status: row.status as LabSessionStatus,
    runnerMode: row.runner_mode as LabSessionRecord["runnerMode"],
    executionAttempted: Number(row.execution_attempted) === 1,
    serverExecutionBlocked: Number(row.server_execution_blocked) === 1,
    authorization: safeParseObj(row.authorization_json) as unknown as LabAuthorizationRecord,
    isolationPolicy: safeParseObj(row.isolation_policy_json) as unknown as LabIsolationPolicy,
    resourceLimits: safeParseObj(row.resource_limits_json) as unknown as LabResourceLimits,
    remoteSessionId: row.remote_session_id ? String(row.remote_session_id) : null,
    observations: obsRaw && Object.keys(obsRaw).length > 0 ? (obsRaw as unknown as LabObservationBundle) : null,
    environmentDestroyedAt: row.environment_destroyed_at ? String(row.environment_destroyed_at) : null,
    destructionStatus: (row.destruction_status as LabSessionRecord["destructionStatus"]) ?? "not_created",
    destructionReceipt: row.destruction_receipt ? String(row.destruction_receipt) : null,
    statusReason: String(row.status_reason ?? ""),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function classifyString(value: string): StringIntelligenceItem["category"] {
  if (/https?:\/\/[^\s'"]+/i.test(value)) return "url";
  if (/android\.permission\.[A-Z0-9_]+/.test(value)) return "permission";
  if (/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/.test(value)) return "ip";
  if (/(?:api[_-]?key|secret|token|password|private[_-]?key|bearer|authorization)/i.test(value)) {
    return "secret-keyword";
  }
  if (/(?:[A-Za-z]:\\|\/(?:etc|usr|var|home|data|assets|frames)\/)/.test(value)) return "path";
  return "general";
}
