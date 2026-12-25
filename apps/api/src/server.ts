import { createHash, randomUUID } from "node:crypto";
import { createWriteStream, existsSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { pipeline } from "node:stream/promises";
import cors from "@fastify/cors";
import multipart from "@fastify/multipart";
import fastifyStatic from "@fastify/static";
import Fastify from "fastify";
import { z } from "zod";
import { unlinkSync } from "node:fs";
import { analyzeApkFile } from "./apk/apk-engine.js";
import type { ApkAnalysisResult } from "./apk/types.js";
import { ApkValidationError, DEFAULT_APK_ZIP_LIMITS } from "./apk/zip-reader.js";
import { analyzeBinaryFile, compareBinaryMetadata, readHexWindow } from "./binary/binary-engine.js";
import type { BinaryAnalysisResult } from "./binary/types.js";
import {
  buildComparisonMarkdown,
  compareApkContents,
  compareBinaryContents,
  type SoftwareComparisonResult,
} from "./compare/compare-engine.js";
import { buildStringIntelligence } from "./intel/string-intel-engine.js";
import { buildVisualIntelligence } from "./intel/visual-intel-engine.js";
import { runSecurityAssessment } from "./security/security-engine.js";
import { runAdvancedStaticAnalysisOnApk } from "./static/static-engine.js";
import type { StaticAnalysisResult } from "./static/types.js";
import { loadConfig, sanitizeFilename } from "./config.js";
import { askCopilot } from "./copilot.js";
import { assembleCopilotContext } from "./copilot/context-builder.js";
import {
  deleteStoredProviderKey,
  getPublicProvidersConfig,
  saveCopilotProviderConfig,
  testProviderConnection,
} from "./copilot/providers.js";
import { searchAndroidDocs } from "./extintel/android-docs.js";
import { lookupNvd, lookupOsv, lookupPackageMetadata, lookupVirusTotalHash } from "./extintel/client.js";
import { deleteExtIntelKey, getPublicExtIntelConfig, saveExtIntelConfig } from "./extintel/config.js";
import { correlateStaticAndDynamic } from "./lab/correlation.js";
import { probeLabInfrastructure } from "./lab/readiness.js";
import { getLabRunnerAdapter, SandboxUnavailableError } from "./lab/runner-adapter.js";
import type { LabObservationBundle } from "./lab/types.js";
import { buildScanPlan, computeFileSha256, detectArtifactKind, JobRunner } from "./job-runner.js";
import { ReaAdapter } from "./rea-adapter.js";
import { readdirSync } from "node:fs";
import { buildJsonReport, buildMarkdownReport } from "./report.js";
import { isSafeAbsoluteInputPath, RateLimiter } from "./security/rate-limiter.js";
import {
  generateReport,
  renderReportCsv,
  renderReportHtml,
  renderReportPdf,
  type ReportType,
} from "./reports/report-builder.js";
import { XRayStore } from "./store.js";
import type { CompareResult } from "./types.js";

const config = loadConfig();
const store = new XRayStore(config);
const rea = new ReaAdapter(config);
const runner = new JobRunner(store, rea);
const limiter = new RateLimiter();

// Automatic retention cleanup for uploaded artifacts so files aren't stored indefinitely
const UPLOAD_RETENTION_MS = Math.max(1, Number(process.env.UPLOAD_RETENTION_HOURS ?? 24)) * 60 * 60 * 1000;
function cleanupExpiredUploads(): number {
  let removed = 0;
  try {
    const cutoff = Date.now() - UPLOAD_RETENTION_MS;
    for (const file of readdirSync(config.artifactsDir)) {
      const full = join(config.artifactsDir, file);
      try {
        const st = statSync(full);
        if (st.isFile() && st.mtimeMs < cutoff) {
          unlinkSync(full);
          removed++;
        }
      } catch {
        // Ignore locked/missing file
      }
    }
  } catch {
    // Ignore missing dir
  }
  return removed;
}
cleanupExpiredUploads();
const cleanupTimer = setInterval(cleanupExpiredUploads, 60 * 60 * 1000);
cleanupTimer.unref();

const app = Fastify({
  logger: { level: "info" },
  bodyLimit: 10 * 1024 * 1024,
});

// Helper: extract authenticated user from Authorization Bearer token
function getRequestUser(req: { headers: Record<string, unknown> }) {
  const authHeader = String(req.headers.authorization ?? "");
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  return { token, user: store.getUserByToken(token) };
}

function getClientIp(req: { ip?: string }): string {
  return String(req.ip ?? "127.0.0.1");
}

// Global sliding-window API rate limit (180 req/min per IP)
app.addHook("onRequest", async (req, reply) => {
  if (!req.url.startsWith("/api/") || req.url === "/api/events") return;
  const ip = getClientIp(req);
  const check = limiter.check(`api:${ip}`, 180, 60_000);
  if (!check.allowed) {
    reply.header("Retry-After", String(check.retryAfterSec));
    return reply.code(429).send({ error: "Rate limit exceeded. Slow down and retry." });
  }
});

// Security response headers (defense-in-depth against MIME sniffing, clickjacking, and script injection)
app.addHook("onSend", async (req, reply, payload) => {
  reply.header("X-Content-Type-Options", "nosniff");
  reply.header("X-Frame-Options", "DENY");
  reply.header("Referrer-Policy", "no-referrer");
  reply.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (!req.url.startsWith("/api/")) {
    reply.header(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
  }
  return payload;
});

const allowedOrigins = new Set(
  (
    process.env.XRAY_CORS_ORIGINS?.split(",").map((s) => s.trim()).filter(Boolean) ?? [
      `http://127.0.0.1:${config.port}`,
      `http://localhost:${config.port}`,
      "http://127.0.0.1:5173",
      "http://localhost:5173",
    ]
  )
);

await app.register(cors, {
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.has(origin)) return cb(null, true);
    return cb(null, false);
  },
});

await app.register(multipart, {
  limits: {
    fileSize: config.maxUploadBytes,
    files: 1,
  },
});

// --- Health & Engine Status ---

app.get("/api/health", async () => ({
  ok: true,
  service: "project-xray-api",
  version: "1.0.0",
  timestamp: new Date().toISOString(),
  reaSource: config.reaCommand.source,
  copilotProvider: config.copilot.provider,
}));

// --- Local Auth & Profile ---

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(6),
  displayName: z.string().min(2).max(80),
  organization: z.string().max(100).optional(),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

app.post("/api/auth/register", async (req, reply) => {
  const ip = getClientIp(req);
  const rl = limiter.check(`auth:${ip}`, 15, 60_000);
  if (!rl.allowed) {
    reply.header("Retry-After", String(rl.retryAfterSec));
    return reply.code(429).send({ error: "Too many auth attempts. Please wait." });
  }
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: "Provide a valid email, display name, and password (6+ chars)." });
  }
  try {
    const out = store.registerUser(parsed.data);
    store.logAudit({
      userId: out.user.id,
      userEmail: out.user.email,
      action: "auth.register",
      resourceType: "user",
      resourceId: out.user.id,
      ipAddress: ip,
      detail: `Registered with role ${out.user.accessRole}`,
    });
    return reply.code(201).send(out);
  } catch (err) {
    return reply.code(409).send({ error: err instanceof Error ? err.message : "Registration failed." });
  }
});

app.post("/api/auth/login", async (req, reply) => {
  const ip = getClientIp(req);
  const rl = limiter.check(`auth:${ip}`, 15, 60_000);
  if (!rl.allowed) {
    reply.header("Retry-After", String(rl.retryAfterSec));
    return reply.code(429).send({ error: "Too many login attempts. Please wait." });
  }
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Email and password are required." });
  const res = store.loginUser(parsed.data.email, parsed.data.password);
  if (!res) {
    store.logAudit({
      userEmail: parsed.data.email.toLowerCase(),
      action: "auth.login_failed",
      resourceType: "user",
      ipAddress: ip,
      detail: "Invalid credentials",
    });
    return reply.code(401).send({ error: "Invalid email or password." });
  }
  store.logAudit({
    userId: res.user.id,
    userEmail: res.user.email,
    action: "auth.login",
    resourceType: "session",
    ipAddress: ip,
  });
  return res;
});

// Support empty POST logout safely (avoids Fastify 415 on form/empty headers)
app.addContentTypeParser("application/x-www-form-urlencoded", { parseAs: "string" }, (_req, body, done) => {
  done(null, body);
});

app.post("/api/auth/logout", async (req) => {
  const { token, user } = getRequestUser(req);
  if (token) store.deleteSession(token);
  if (user) {
    store.logAudit({
      userId: user.id,
      userEmail: user.email,
      action: "auth.logout",
      resourceType: "session",
      ipAddress: getClientIp(req),
    });
  }
  return { ok: true };
});

app.get("/api/auth/me", async (req) => {
  const { user } = getRequestUser(req);
  return { authenticated: Boolean(user), user };
});

app.put("/api/auth/me", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  const schema = z.object({ displayName: z.string().min(2).max(80), organization: z.string().min(1).max(100) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid profile fields." });
  const updated = store.updateUserProfile(user.id, parsed.data.displayName, parsed.data.organization);
  store.logAudit({ userId: user.id, userEmail: user.email, action: "profile.update", resourceType: "user", resourceId: user.id, ipAddress: getClientIp(req) });
  return { user: updated };
});

// --- Database Migrations, Multi-User Settings, Notes, Saved Reports, RBAC & Audit Logs ---

app.get("/api/migrations", async () => ({
  migrations: store.appliedMigrations,
}));

app.get("/api/user/settings", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  return store.getUserSettings(user.id);
});

app.put("/api/user/settings", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  const schema = z.object({
    retentionDays: z.number().int().min(1).max(3650),
    defaultReportFormat: z.enum(["pdf", "html", "json", "csv"]),
    autoDeleteUploads: z.boolean(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid settings values." });
  const saved = store.saveUserSettings({ userId: user.id, ...parsed.data });
  store.logAudit({ userId: user.id, userEmail: user.email, action: "settings.update", resourceType: "settings", resourceId: user.id, ipAddress: getClientIp(req) });
  return saved;
});

app.delete("/api/user/data", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  const q = req.query as { deleteAccount?: string };
  const deleteAccount = q.deleteAccount === "1" || q.deleteAccount === "true";
  const result = store.deleteUserData(user.id, deleteAccount);
  store.logAudit({
    userId: deleteAccount ? null : user.id,
    userEmail: user.email,
    action: "account.data_deleted",
    resourceType: "user",
    resourceId: user.id,
    ipAddress: getClientIp(req),
    detail: `projects=${result.projectsDeleted}, reports=${result.reportsDeleted}, accountDeleted=${result.accountDeleted}`,
  });
  return result;
});

// Investigation renaming & ownership guard
app.patch("/api/projects/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const project = store.getProject(id);
  if (!project) return reply.code(404).send({ error: "Project not found." });

  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    store.logAudit({ userId: user?.id, userEmail: user?.email, action: "auth.denied", resourceType: "project", resourceId: id, ipAddress: getClientIp(req), detail: "Rename denied" });
    return reply.code(403).send({ error: "You do not have permission to modify this investigation." });
  }
  if (user?.accessRole === "viewer") {
    return reply.code(403).send({ error: "Viewer role cannot modify investigations." });
  }

  const schema = z.object({ name: z.string().min(1).max(120), description: z.string().max(1000).optional() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid name/description." });
  const updated = store.renameProject(id, parsed.data.name, parsed.data.description ?? project.description);
  store.logAudit({ userId: user?.id, userEmail: user?.email, action: "project.rename", resourceType: "project", resourceId: id, ipAddress: getClientIp(req), detail: parsed.data.name });
  return { project: updated };
});

// Investigation Notes
app.get("/api/projects/:id/notes", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  return { notes: store.listInvestigationNotes(id) };
});

app.post("/api/projects/:id/notes", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const project = store.getProject(id);
  if (!project) return reply.code(404).send({ error: "Project not found." });
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  if (user?.accessRole === "viewer") {
    return reply.code(403).send({ error: "Viewer role cannot add notes." });
  }
  const schema = z.object({ content: z.string().min(1).max(4000) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Note content is required." });
  const note = store.addInvestigationNote(id, user?.id ?? null, user?.displayName ?? "Local Operator", parsed.data.content);
  store.logAudit({ userId: user?.id, userEmail: user?.email, action: "note.add", resourceType: "note", resourceId: note.id, ipAddress: getClientIp(req) });
  return reply.code(201).send({ note });
});

app.delete("/api/notes/:noteId", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  const { noteId } = req.params as { noteId: string };
  const ok = store.deleteInvestigationNote(noteId, user.id, user.accessRole === "admin");
  if (!ok) return reply.code(403).send({ error: "Note not found or forbidden." });
  return { deleted: true };
});

// Persistent Saved Reports
app.get("/api/saved-reports", async (req) => {
  const { user } = getRequestUser(req);
  return { reports: store.listStoredReports(user?.id ?? null, user?.accessRole === "admin") };
});

app.post("/api/saved-reports", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required to save reports." });
  if (user.accessRole === "viewer") return reply.code(403).send({ error: "Viewer role cannot save reports." });
  const schema = z.object({
    type: z.enum(["executive", "apk", "static", "security", "binary", "libraries", "comparison", "technical"]),
    projectId: z.string().optional(),
    comparisonId: z.string().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid report request." });
  const generated = generateReport(store, parsed.data.type, {
    projectId: parsed.data.projectId || null,
    comparisonId: parsed.data.comparisonId || null,
  });
  const saved = store.saveStoredReport({
    projectId: parsed.data.projectId || null,
    ownerUserId: user.id,
    reportType: generated.reportType,
    format: "json",
    title: generated.title,
    reproducibleDigest: generated.reproducibleDigest,
    contentText: JSON.stringify(generated),
  });
  store.logAudit({ userId: user.id, userEmail: user.email, action: "report.save", resourceType: "saved_report", resourceId: saved.id, ipAddress: getClientIp(req) });
  return reply.code(201).send({ report: saved });
});

app.get("/api/saved-reports/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const rec = store.getStoredReport(id);
  if (!rec) return reply.code(404).send({ error: "Saved report not found." });
  if (rec.ownerUserId && (!user || (user.id !== rec.ownerUserId && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  return rec;
});

app.delete("/api/saved-reports/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  const { id } = req.params as { id: string };
  const ok = store.deleteStoredReport(id, user.id, user.accessRole === "admin");
  if (!ok) return reply.code(403).send({ error: "Saved report not found or forbidden." });
  return { deleted: true };
});

// Audit Logs & Admin RBAC
app.get("/api/audit-logs", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  return { logs: store.listAuditLogs(user.id, user.accessRole === "admin", 120) };
});

app.get("/api/admin/users", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  if (user.accessRole !== "admin") return reply.code(403).send({ error: "Administrator role required." });
  return { users: store.listAllUsers() };
});

app.patch("/api/admin/users/:id/role", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user) return reply.code(401).send({ error: "Authentication required." });
  if (user.accessRole !== "admin") return reply.code(403).send({ error: "Administrator role required." });
  const { id } = req.params as { id: string };
  const schema = z.object({ accessRole: z.enum(["admin", "analyst", "viewer"]) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid role." });
  const ok = store.updateUserRole(id, parsed.data.accessRole);
  if (!ok) return reply.code(404).send({ error: "User not found." });
  store.logAudit({ userId: user.id, userEmail: user.email, action: "rbac.role_updated", resourceType: "user", resourceId: id, ipAddress: getClientIp(req), detail: parsed.data.accessRole });
  return { updated: true };
});

app.post("/api/maintenance/cleanup", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (!user || user.accessRole !== "admin") return reply.code(403).send({ error: "Administrator role required." });
  const removed = cleanupExpiredUploads();
  store.logAudit({ userId: user.id, userEmail: user.email, action: "maintenance.cleanup", resourceType: "uploads", ipAddress: getClientIp(req), detail: `removed=${removed}` });
  return { removed };
});

app.get("/api/settings/profile", async () => store.getWorkspaceProfile());

app.put("/api/settings/profile", async (req, reply) => {
  const schema = z.object({
    displayName: z.string().min(1).max(80),
    email: z.string().min(3).max(120),
    role: z.string().min(1).max(80),
    organization: z.string().min(1).max(100),
    retentionDays: z.number().int().min(7).max(3650),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid profile fields." });
  return store.saveWorkspaceProfile(parsed.data);
});

// --- X-RAY LAB (Optional Controlled Dynamic-Analysis Integration Interface) ---

const labCreateSchema = z.object({
  projectId: z.string().nullable().optional(),
  apkAnalysisId: z.string().nullable().optional(),
  targetName: z.string().min(1).max(160),
  targetSha256: z.string().regex(/^[0-9a-f]{64}$/i).nullable().optional(),
  networkMode: z.enum(["airgapped", "sinkhole-dns", "monitored-proxy"]).default("airgapped"),
  cpuCores: z.number().int().min(1).max(4).default(2),
  memoryMb: z.number().int().min(512).max(4096).default(2048),
  diskMb: z.number().int().min(512).max(8192).default(2048),
  maxDurationSec: z.number().int().min(15).max(300).default(120),
  authorized: z.literal(true),
  ownerConfirmed: z.literal(true),
  noProductionDataConfirmed: z.literal(true),
  isolatedNetworkAcknowledged: z.literal(true),
  disposableTeardownAcknowledged: z.literal(true),
  purposeNote: z.string().min(5).max(500),
});

const labObservationSchema = z.object({
  emulatorInfo: z.object({
    platform: z.string().min(1).max(100),
    androidVersion: z.string().max(40).nullable().optional(),
    apiLevel: z.number().int().min(1).max(100).nullable().optional(),
    imageLabel: z.string().max(120).nullable().optional(),
    networkMode: z.enum(["airgapped", "sinkhole-dns", "monitored-proxy"]).default("airgapped"),
    disposableId: z.string().max(120).nullable().optional(),
  }),
  collectedAt: z.string().optional(),
  startup: z.array(z.object({
    timestamp: z.string(),
    component: z.string(),
    event: z.string(),
    launchTimeMs: z.number().nullable().optional(),
    coldStart: z.boolean().nullable().optional(),
  })).max(200).default([]),
  permissions: z.array(z.object({
    timestamp: z.string(),
    permission: z.string(),
    caller: z.string().nullable().optional(),
    outcome: z.enum(["requested", "granted", "denied", "unknown"]).default("requested"),
  })).max(300).default([]),
  processes: z.array(z.object({
    timestamp: z.string(),
    pid: z.number().int(),
    name: z.string(),
    uid: z.number().int().nullable().optional(),
    rssKb: z.number().nullable().optional(),
    threads: z.number().int().nullable().optional(),
    state: z.string().default("running"),
  })).max(300).default([]),
  fileActivity: z.array(z.object({
    timestamp: z.string(),
    operation: z.enum(["open", "read", "write", "create", "delete", "chmod", "rename"]),
    path: z.string(),
    process: z.string().nullable().optional(),
    bytes: z.number().nullable().optional(),
  })).max(500).default([]),
  network: z.array(z.object({
    timestamp: z.string(),
    protocol: z.enum(["tcp", "udp", "http", "https", "tls", "other"]),
    destinationIp: z.string(),
    destinationPort: z.number().int().min(0).max(65535),
    hostname: z.string().nullable().optional(),
    direction: z.enum(["outbound", "inbound"]).default("outbound"),
    bytesSent: z.number().nullable().optional(),
    bytesReceived: z.number().nullable().optional(),
    blockedByPolicy: z.boolean().default(false),
  })).max(500).default([]),
  dns: z.array(z.object({
    timestamp: z.string(),
    query: z.string(),
    recordType: z.string().default("A"),
    responseCode: z.string().default("NOERROR"),
    resolvedIps: z.array(z.string()).default([]),
    sinkholed: z.boolean().default(true),
  })).max(500).default([]),
  crashes: z.array(z.object({
    timestamp: z.string(),
    process: z.string(),
    signalOrException: z.string(),
    message: z.string(),
    stackPreview: z.string().nullable().optional(),
  })).max(200).default([]),
  runtimeErrors: z.array(z.object({
    timestamp: z.string(),
    severity: z.enum(["warn", "error", "fatal"]).default("error"),
    tag: z.string(),
    message: z.string(),
  })).max(300).default([]),
  timeline: z.array(z.object({
    timestamp: z.string(),
    category: z.enum(["lifecycle", "startup", "permission", "process", "file", "network", "dns", "crash", "error", "policy"]),
    summary: z.string(),
    detail: z.string().nullable().optional(),
  })).max(800).default([]),
  limitations: z.array(z.string()).max(30).default([]),
});

app.get("/api/lab/status", async () => {
  return probeLabInfrastructure();
});

app.get("/api/lab/sessions", async (req) => {
  const { user } = getRequestUser(req);
  return {
    sessions: store.listLabSessions(user?.id ?? null, user?.accessRole === "admin"),
  };
});

app.get("/api/lab/sessions/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const session = store.getLabSession(id);
  if (!session) return reply.code(404).send({ error: "X-RAY LAB session not found." });
  if (session.ownerUserId && (!user || (user.id !== session.ownerUserId && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to view this lab session." });
  }

  const logs = store.listLabSessionLogs(id);
  let apk: ApkAnalysisResult | null = null;
  let sta: StaticAnalysisResult | null = null;
  if (session.apkAnalysisId) {
    apk = store.getApkAnalysis(session.apkAnalysisId) as ApkAnalysisResult | null;
    const staticMeta = store.listStaticAnalyses().find((s) => s.apkAnalysisId === session.apkAnalysisId);
    if (staticMeta) sta = store.getStaticAnalysis(staticMeta.id) as StaticAnalysisResult | null;
  } else if (session.projectId) {
    const apkMeta = store.listApkAnalyses().find((a) => a.projectId === session.projectId);
    if (apkMeta) {
      apk = store.getApkAnalysis(apkMeta.id) as ApkAnalysisResult | null;
      const staticMeta = store.listStaticAnalyses().find((s) => s.apkAnalysisId === apkMeta.id);
      if (staticMeta) sta = store.getStaticAnalysis(staticMeta.id) as StaticAnalysisResult | null;
    }
  }

  const correlation = correlateStaticAndDynamic(apk, sta, session.observations);
  return { session, logs, correlation };
});

app.post("/api/lab/sessions", async (req, reply) => {
  const { user } = getRequestUser(req);
  if (user?.accessRole === "viewer") {
    return reply.code(403).send({ error: "Viewer role cannot create dynamic-analysis sessions." });
  }
  const parsed = labCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({
      error: "All explicit authorization acknowledgements, purpose note (5+ chars), and valid resource limits are required.",
      issues: parsed.error.issues,
    });
  }

  const infra = await probeLabInfrastructure();
  const d = parsed.data;
  const session = store.createLabSession({
    projectId: d.projectId || null,
    apkAnalysisId: d.apkAnalysisId || null,
    targetName: d.targetName,
    targetSha256: d.targetSha256?.toLowerCase() ?? null,
    ownerUserId: user?.id ?? null,
    status: infra.readyForDynamicExecution ? "authorized_awaiting_runner" : "blocked_no_infra",
    runnerMode: infra.readyForDynamicExecution ? "remote-runner" : "unavailable",
    executionAttempted: false,
    serverExecutionBlocked: true,
    authorization: {
      authorized: true,
      ownerConfirmed: true,
      noProductionDataConfirmed: true,
      isolatedNetworkAcknowledged: true,
      disposableTeardownAcknowledged: true,
      purposeNote: d.purposeNote.trim(),
      authorizedByUserId: user?.id ?? null,
      authorizedByEmail: user?.email ?? null,
      authorizedAt: new Date().toISOString(),
    },
    isolationPolicy: {
      networkMode: d.networkMode,
      mountHostFiles: false,
      forwardHostCredentials: false,
      allowProductionAccounts: false,
      disposableSnapshotReset: true,
      enforceHostIsolation: true,
      antiEvasionPolicy: "no-stealth-no-evasion-no-persistence-no-exploitation",
    },
    resourceLimits: {
      cpuCores: d.cpuCores,
      memoryMb: d.memoryMb,
      diskMb: d.diskMb,
      maxDurationSec: d.maxDurationSec,
    },
    statusReason: infra.readyForDynamicExecution
      ? "Explicitly authorized and ready to dispatch to the separate isolated X-RAY LAB runner."
      : "Blocked: no separate disposable Android emulator runner is configured/reachable. Target was NOT executed on the application server.",
  });

  store.addLabSessionLog(session.id, "security", "authorization", "Explicit user authorization recorded.", {
    networkMode: d.networkMode,
    resourceLimits: session.resourceLimits,
    purposeNote: d.purposeNote.trim(),
  });
  store.addLabSessionLog(
    session.id,
    infra.readyForDynamicExecution ? "info" : "warn",
    "readiness",
    infra.readyForDynamicExecution
      ? "External isolated runner reachable; awaiting explicit Start dispatch."
      : "Execution blocked safely: isolated disposable Android emulator infrastructure is missing on this host.",
    { missingRequirementsCount: infra.missingRequirements.length }
  );
  store.logAudit({
    userId: user?.id,
    userEmail: user?.email,
    action: "lab.session_created",
    resourceType: "lab_session",
    resourceId: session.id,
    ipAddress: getClientIp(req),
    detail: `status=${session.status} network=${d.networkMode}`,
  });

  return reply.code(201).send({ session, infrastructure: infra });
});

app.post("/api/lab/sessions/:id/start", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const session = store.getLabSession(id);
  if (!session) return reply.code(404).send({ error: "X-RAY LAB session not found." });
  if (session.ownerUserId && (!user || (user.id !== session.ownerUserId && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  if (user?.accessRole === "viewer") return reply.code(403).send({ error: "Viewer role cannot start lab sessions." });

  const adapter = getLabRunnerAdapter();
  try {
    const res = await adapter.startSession(session);
    const updated = store.updateLabSession(id, {
      status: res.status,
      runnerMode: "remote-runner",
      executionAttempted: true,
      serverExecutionBlocked: true,
      remoteSessionId: res.remoteSessionId,
      observations: res.observations ?? session.observations,
      destructionStatus: "pending",
      statusReason: res.message,
    })!;
    store.addLabSessionLog(id, "info", "dispatch", res.message, { remoteSessionId: res.remoteSessionId });
    return { session: updated };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to dispatch to isolated runner.";
    const isUnavailable = err instanceof SandboxUnavailableError;
    store.updateLabSession(id, {
      status: isUnavailable ? "blocked_no_infra" : "failed",
      executionAttempted: !isUnavailable,
      serverExecutionBlocked: true,
      statusReason: msg,
    });
    store.addLabSessionLog(id, isUnavailable ? "security" : "error", "dispatch_blocked", msg);
    return reply.code(isUnavailable ? 503 : 502).send({
      error: msg,
      code: isUnavailable ? "SANDBOX_UNAVAILABLE" : "RUNNER_ERROR",
      executedOnAppServer: false,
    });
  }
});

app.post("/api/lab/sessions/:id/import-observations", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const session = store.getLabSession(id);
  if (!session) return reply.code(404).send({ error: "X-RAY LAB session not found." });
  if (session.ownerUserId && (!user || (user.id !== session.ownerUserId && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  if (user?.accessRole === "viewer") return reply.code(403).send({ error: "Viewer role cannot import observations." });

  const parsed = labObservationSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: "Invalid observation bundle JSON.", issues: parsed.error.issues });
  }

  const bundle: LabObservationBundle = {
    provenance: "imported-external-emulator",
    emulatorInfo: {
      platform: parsed.data.emulatorInfo.platform,
      androidVersion: parsed.data.emulatorInfo.androidVersion ?? null,
      apiLevel: parsed.data.emulatorInfo.apiLevel ?? null,
      imageLabel: parsed.data.emulatorInfo.imageLabel ?? null,
      networkMode: parsed.data.emulatorInfo.networkMode,
      disposableId: parsed.data.emulatorInfo.disposableId ?? null,
    },
    collectedAt: parsed.data.collectedAt ?? new Date().toISOString(),
    startup: parsed.data.startup.map((x) => ({ ...x, launchTimeMs: x.launchTimeMs ?? null, coldStart: x.coldStart ?? null })),
    permissions: parsed.data.permissions.map((x) => ({ ...x, caller: x.caller ?? null })),
    processes: parsed.data.processes.map((x) => ({ ...x, uid: x.uid ?? null, rssKb: x.rssKb ?? null, threads: x.threads ?? null })),
    fileActivity: parsed.data.fileActivity.map((x) => ({ ...x, process: x.process ?? null, bytes: x.bytes ?? null })),
    network: parsed.data.network.map((x) => ({ ...x, hostname: x.hostname ?? null, bytesSent: x.bytesSent ?? null, bytesReceived: x.bytesReceived ?? null })),
    dns: parsed.data.dns,
    crashes: parsed.data.crashes.map((x) => ({ ...x, stackPreview: x.stackPreview ?? null })),
    runtimeErrors: parsed.data.runtimeErrors,
    timeline: parsed.data.timeline.map((x) => ({ ...x, detail: x.detail ?? null })),
    limitations: parsed.data.limitations,
  };

  const updated = store.updateLabSession(id, {
    status: "imported",
    runnerMode: "external-import",
    serverExecutionBlocked: true,
    observations: bundle,
    destructionStatus: session.destructionStatus === "destroyed" ? "destroyed" : "external_user_managed",
    statusReason: "Imported real dynamic observation bundle captured in an external user-managed disposable emulator.",
  })!;

  store.addLabSessionLog(id, "info", "observations_imported", "Imported external disposable-emulator observation bundle.", {
    startup: bundle.startup.length,
    permissions: bundle.permissions.length,
    processes: bundle.processes.length,
    fileActivity: bundle.fileActivity.length,
    network: bundle.network.length,
    dns: bundle.dns.length,
    crashes: bundle.crashes.length,
    runtimeErrors: bundle.runtimeErrors.length,
  });

  return { session: updated };
});

app.post("/api/lab/sessions/:id/destroy", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const session = store.getLabSession(id);
  if (!session) return reply.code(404).send({ error: "X-RAY LAB session not found." });
  if (session.ownerUserId && (!user || (user.id !== session.ownerUserId && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  const adapter = getLabRunnerAdapter();
  try {
    const res = session.runnerMode === "remote-runner"
      ? await adapter.destroySession(session)
      : {
          destroyed: true,
          receipt: `local-confirmed-${id.slice(0, 12)}`,
          message: "No server-side emulator existed; session closed and marked destroyed/disposed.",
        };
    const now = new Date().toISOString();
    const updated = store.updateLabSession(id, {
      status: "destroyed",
      environmentDestroyedAt: now,
      destructionStatus: "destroyed",
      destructionReceipt: res.receipt,
      statusReason: res.message,
    })!;
    store.addLabSessionLog(id, "security", "environment_destroyed", res.message, { receipt: res.receipt });
    store.logAudit({
      userId: user?.id,
      userEmail: user?.email,
      action: "lab.session_destroyed",
      resourceType: "lab_session",
      resourceId: id,
      ipAddress: getClientIp(req),
      detail: res.receipt,
    });
    return { session: updated };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to destroy remote environment.";
    store.addLabSessionLog(id, "error", "destroy_failed", msg);
    return reply.code(502).send({ error: msg });
  }
});

app.delete("/api/lab/sessions/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const session = store.getLabSession(id);
  if (!session) return reply.code(404).send({ error: "X-RAY LAB session not found." });
  if (session.ownerUserId && (!user || (user.id !== session.ownerUserId && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "Forbidden." });
  }
  if (user?.accessRole === "viewer") return reply.code(403).send({ error: "Viewer role cannot delete lab sessions." });
  store.deleteLabSession(id);
  store.logAudit({
    userId: user?.id,
    userEmail: user?.email,
    action: "lab.session_deleted",
    resourceType: "lab_session",
    resourceId: id,
    ipAddress: getClientIp(req),
  });
  return { deleted: true };
});

// --- Optional External Intelligence Layer (OSV, NVD, VirusTotal Hash-Only, Packages, Android Docs) ---

app.get("/api/ext-intel/config", async () => getPublicExtIntelConfig(config, store));

app.put("/api/ext-intel/config", async (req, reply) => {
  const guard = canManageCopilotConfig(req);
  if (!guard.ok) return reply.code(guard.status ?? 403).send({ error: guard.error });
  const schema = z.object({
    cacheTtlHours: z.number().int().min(1).max(168).optional(),
    enabled: z
      .object({
        osv: z.boolean().optional(),
        nvd: z.boolean().optional(),
        virustotal: z.boolean().optional(),
        packages: z.boolean().optional(),
        "android-docs": z.boolean().optional(),
      })
      .optional(),
    providerKey: z
      .object({
        provider: z.enum(["nvd", "virustotal"]),
        apiKey: z.string().min(1).max(400),
      })
      .optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid external intelligence configuration." });
  const out = saveExtIntelConfig(config, store, parsed.data);
  store.logAudit({
    userId: guard.user?.id,
    userEmail: guard.user?.email,
    action: "ext_intel.config_update",
    resourceType: "ext_intel",
    resourceId: parsed.data.providerKey?.provider ?? "settings",
    ipAddress: getClientIp(req),
  });
  return out;
});

app.delete("/api/ext-intel/config/key/:provider", async (req, reply) => {
  const guard = canManageCopilotConfig(req);
  if (!guard.ok) return reply.code(guard.status ?? 403).send({ error: guard.error });
  const { provider } = req.params as { provider: string };
  if (provider !== "nvd" && provider !== "virustotal") {
    return reply.code(400).send({ error: "Invalid provider key ID." });
  }
  const out = deleteExtIntelKey(config, store, provider);
  store.logAudit({
    userId: guard.user?.id,
    userEmail: guard.user?.email,
    action: "ext_intel.key_deleted",
    resourceType: "ext_intel",
    resourceId: provider,
    ipAddress: getClientIp(req),
  });
  return out;
});

app.delete("/api/ext-intel/cache", async (req, reply) => {
  const guard = canManageCopilotConfig(req);
  if (!guard.ok) return reply.code(guard.status ?? 403).send({ error: guard.error });
  const removed = store.clearExtIntelCache();
  return { cleared: true, removed };
});

app.get("/api/ext-intel/history", async (req) => {
  const limit = Math.min(200, Math.max(10, Number((req.query as { limit?: string }).limit ?? 80)));
  return { history: store.listExtIntelHistory(limit) };
});

app.post("/api/ext-intel/lookup/osv", async (req, reply) => {
  const schema = z.object({
    ecosystem: z.string().min(1).max(40),
    name: z.string().min(1).max(200),
    version: z.string().max(80).optional(),
    projectId: z.string().nullable().optional(),
    forceRefresh: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide ecosystem and package name." });
  return lookupOsv(config, store, limiter, parsed.data);
});

app.post("/api/ext-intel/lookup/nvd", async (req, reply) => {
  const schema = z.object({
    query: z.string().max(160).optional(),
    cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/i).optional(),
    projectId: z.string().nullable().optional(),
    forceRefresh: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success || (!parsed.data.cveId && !parsed.data.query?.trim())) {
    return reply.code(400).send({ error: "Provide a valid cveId (e.g. CVE-2021-44228) or keyword query." });
  }
  return lookupNvd(config, store, limiter, parsed.data);
});

app.post("/api/ext-intel/lookup/virustotal", async (req, reply) => {
  const schema = z.object({
    sha256: z.string().regex(/^[0-9a-f]{64}$/i),
    approved: z.literal(true),
    projectId: z.string().nullable().optional(),
    forceRefresh: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({
      error: "VirusTotal lookup is strictly hash-only (64-char SHA-256) and requires approved: true. Files are NEVER uploaded.",
    });
  }
  const { user } = getRequestUser(req);
  store.logAudit({
    userId: user?.id,
    userEmail: user?.email,
    action: "ext_intel.virustotal_hash_lookup",
    resourceType: "sha256",
    resourceId: parsed.data.sha256.toLowerCase(),
    ipAddress: getClientIp(req),
    detail: "Hash-only query (no file upload)",
  });
  return lookupVirusTotalHash(config, store, limiter, parsed.data);
});

app.post("/api/ext-intel/lookup/package", async (req, reply) => {
  const schema = z.object({
    registry: z.enum(["npm", "maven", "pypi"]),
    name: z.string().min(1).max(200),
    projectId: z.string().nullable().optional(),
    forceRefresh: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide registry (npm|maven|pypi) and package name." });
  return lookupPackageMetadata(config, store, limiter, parsed.data);
});

app.get("/api/ext-intel/lookup/android-doc", async (req) => {
  const q = String((req.query as { q?: string }).q ?? "");
  return {
    provider: "android-docs",
    sourceAttribution: "Android Developer Documentation (Offline Curated Reference)",
    provenance: "external-intelligence",
    localConfirmation: false,
    lastCheckedAt: new Date().toISOString(),
    items: searchAndroidDocs(q),
  };
});

app.post("/api/ext-intel/match-dependencies", async (req, reply) => {
  const schema = z.object({
    dependencies: z
      .array(z.object({ ecosystem: z.string().min(1).max(40), name: z.string().min(1).max(200), version: z.string().max(80).optional() }))
      .min(1)
      .max(15),
    projectId: z.string().nullable().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide 1–15 dependencies to match against OSV." });
  const results = [];
  for (const dep of parsed.data.dependencies) {
    const res = await lookupOsv(config, store, limiter, {
      ecosystem: dep.ecosystem,
      name: dep.name,
      version: dep.version,
      projectId: parsed.data.projectId ?? null,
    });
    results.push({ dependency: dep, result: res });
  }
  return {
    provenance: "external-intelligence",
    localConfirmation: false,
    count: results.length,
    results,
  };
});

// --- Cross-Project Intelligence, History & Reports ---

app.get("/api/history", async (req) => {
  const limit = Math.min(300, Math.max(10, Number((req.query as { limit?: string }).limit ?? 100)));
  return { jobs: store.listAllHistory(limit) };
});

app.get("/api/reports", async () => ({
  reports: store.listProjectSummaries(),
  comparisons: store.listComparisons(),
}));

app.get("/api/reports/generate", async (req, reply) => {
  const q = req.query as {
    type?: string;
    format?: string;
    projectId?: string;
    comparisonId?: string;
  };
  const validTypes: ReportType[] = [
    "executive",
    "apk",
    "static",
    "security",
    "binary",
    "libraries",
    "comparison",
    "technical",
  ];
  const reportType: ReportType = validTypes.includes(q.type as ReportType)
    ? (q.type as ReportType)
    : "executive";
  const format = String(q.format ?? "json").toLowerCase();

  const report = generateReport(store, reportType, {
    projectId: q.projectId || null,
    comparisonId: q.comparisonId || null,
  });

  if (format === "pdf") {
    const pdfBuf = renderReportPdf(report);
    reply.header("Content-Type", "application/pdf");
    reply.header("Content-Disposition", `attachment; filename="xray-${reportType}-${report.reportId}.pdf"`);
    return reply.send(pdfBuf);
  }
  if (format === "html") {
    const html = renderReportHtml(report);
    reply.header("Content-Type", "text/html; charset=utf-8");
    reply.header("Content-Disposition", `attachment; filename="xray-${reportType}-${report.reportId}.html"`);
    return reply.send(html);
  }
  if (format === "csv") {
    const csv = renderReportCsv(report);
    reply.header("Content-Type", "text/csv; charset=utf-8");
    reply.header("Content-Disposition", `attachment; filename="xray-${reportType}-${report.reportId}.csv"`);
    return reply.send(csv);
  }

  return report;
});

// --- Transparent Rule-Based Security Assessment Routes ---

app.get("/api/security/assessment", async (req) => {
  const q = req.query as { projectId?: string };
  return runSecurityAssessment(store, q.projectId || null);
});

app.get("/api/security/assessment/:projectId", async (req) => {
  const { projectId } = req.params as { projectId: string };
  return runSecurityAssessment(store, projectId);
});

// --- Visual Intelligence Forensics Graph API ---

app.get("/api/visual/intelligence", async () => buildVisualIntelligence(store));

app.get("/api/intelligence/strings", async (req) => {
  const q = req.query as { q?: string; regex?: string; category?: string; source?: string; limit?: string };
  return buildStringIntelligence(store, {
    query: q.q,
    isRegex: q.regex === "1" || q.regex === "true",
    category: q.category,
    sourceType: q.source,
    limit: Number(q.limit ?? 250),
  });
});

app.get("/api/intelligence/permissions", async () => {
  const manifestPermissions = store.listAllApkPermissions();
  const stringPermissions = store.listAllStringIntelligence(undefined, "permission", 200).map((s) => {
    const match = /android\.permission\.([A-Z0-9_]+)/.exec(s.value);
    const perm = match ? `android.permission.${match[1]}` : s.value;
    return {
      permission: perm,
      projectId: s.projectId,
      projectName: s.projectName,
      evidenceId: s.evidenceId,
      source: "printable-strings",
      riskNote: "Observed string reference in scanned artifact",
    };
  });

  const status = await rea.getEngineStatus(false);
  const apkProjects = store.listProjectSummaries().filter((p) => p.targetType === "apk");
  const jadxGroup = status.groups.find((g) => g.names.includes("inspect_android_package"));
  const apktoolGroup = status.groups.find((g) => g.names.includes("decode_android_resources"));

  const detectedPermissions = [...manifestPermissions, ...stringPermissions];

  return {
    apkProjectCount: Math.max(apkProjects.length, store.listApkAnalyses().length),
    jadxInstalled: Boolean(jadxGroup?.available),
    apktoolInstalled: Boolean(apktoolGroup?.available),
    detectedPermissions,
    note:
      manifestPermissions.length > 0
        ? "Built-in binary AXML decoder parsed real AndroidManifest.xml permissions offline. Optional JADX adds Java/Kotlin call-site tracing."
        : "Built-in binary AXML decoder is active for uploaded APKs. Optional JADX/APKTool add full Java/Kotlin decompilation and XML resource tables.",
  };
});

// --- Core Offline APK Intelligence Engine Routes ---

app.get("/api/apk/analyses", async () => ({
  analyses: store.listApkAnalyses(),
}));

app.get("/api/apk/analyses/:id", async (req, reply) => {
  const { id } = req.params as { id: string };
  const record = store.getApkAnalysis(id);
  if (!record) return reply.code(404).send({ error: "APK analysis not found." });
  return record;
});

async function runAndPersistApkAnalysis(
  filePath: string,
  originalName: string,
  sourceMode: "upload" | "local-path"
) {
  const result = await analyzeApkFile({
    filePath,
    originalName,
    rea,
    logger: (msg) => app.log.info(msg),
  });

  const project = store.createProject({
    name: result.app.label || result.app.packageName || originalName,
    description: result.app.packageName
      ? `${result.app.packageName}${result.app.versionName ? ` v${result.app.versionName}` : ""} (APK Intelligence)`
      : `Offline APK analysis of ${originalName}`,
    targetType: "apk",
    primarySha256: result.file.sha256,
    authorizedNote: `Authorized offline APK ${sourceMode}`,
  });

  result.projectId = project.id;

  const artifact = store.createArtifact({
    projectId: project.id,
    name: originalName,
    sha256: result.file.sha256,
    sizeBytes: result.file.sizeBytes,
    mimeType: "application/vnd.android.package-archive",
    detectedKind: "apk",
    localPath: filePath,
    isDirectory: false,
    sourceMode,
  });

  const job = store.createJob({
    projectId: project.id,
    artifactId: artifact.id,
    toolName: "project_xray_apk_engine",
    args: { name: originalName },
  });

  store.saveEvidence({
    evidenceId: result.id,
    projectId: project.id,
    artifactId: artifact.id,
    jobId: job.id,
    operation: "apk_intelligence_analysis",
    providerId: "project-xray-apk-engine",
    providerName: "Project X-Ray Core APK Engine (AXML/ARSC/ZIP/X509)",
    confidence: "observed",
    authority: "shipped-artifact",
    subjectSha256: result.file.sha256,
    summary: {
      packageName: result.app.packageName,
      label: result.app.label,
      versionName: result.app.versionName,
      versionCode: result.app.versionCode,
      minSdkVersion: result.app.minSdkVersion,
      targetSdkVersion: result.app.targetSdkVersion,
      permissionCount: result.permissions.length,
      componentCount: result.components.totals.all,
      exportedCount: result.components.totals.exported,
      findingCount: result.findings.length,
      signingSchemes: result.signing.schemes,
    },
    limitations: result.limitations,
    untrusted: true,
    fullPayload: result as unknown as Record<string, unknown>,
  });

  for (const f of result.findings) {
    store.addFinding({
      projectId: project.id,
      evidenceId: result.id,
      ruleId: f.id,
      title: f.title,
      severity: f.severity,
      status: "observed",
      observation: f.observation,
      remediation: f.remediation,
      location: f.location,
    });
  }

  store.updateJob(job.id, {
    status: "completed",
    progressPct: 100,
    stage: "completed",
    evidenceId: result.id,
    durationMs: result.durationMs,
    finishedAt: new Date().toISOString(),
  });

  store.saveApkAnalysis(result);

  // Automatically run advanced DEX & static analysis on the uploaded APK
  try {
    const staticResult = runAdvancedStaticAnalysisOnApk(filePath, result);
    store.saveStaticAnalysis(staticResult);
    return { project, artifact, result, staticAnalysisId: staticResult.id };
  } catch (err) {
    app.log.warn(`Static DEX analysis skipped: ${err instanceof Error ? err.message : String(err)}`);
    return { project, artifact, result, staticAnalysisId: null };
  }
}

// --- Advanced Static Analysis Routes ---

app.get("/api/static/analyses", async () => ({
  analyses: store.listStaticAnalyses(),
}));

app.get("/api/static/analyses/:id", async (req, reply) => {
  const { id } = req.params as { id: string };
  const record = store.getStaticAnalysis(id);
  if (!record) return reply.code(404).send({ error: "Static analysis not found." });
  return record;
});

app.post("/api/static/analyze-apk/:apkId", async (req, reply) => {
  const { apkId } = req.params as { apkId: string };
  const apkJson = store.getApkAnalysis(apkId) as ApkAnalysisResult | null;
  if (!apkJson || !apkJson.projectId) {
    return reply.code(404).send({ error: "APK analysis not found." });
  }
  const artifacts = store.listArtifactsByProject(apkJson.projectId);
  const artifact = artifacts[0];
  if (!artifact || !existsSync(artifact.localPath)) {
    return reply.code(404).send({ error: "Underlying APK file is no longer available on disk." });
  }
  const staticResult = runAdvancedStaticAnalysisOnApk(artifact.localPath, apkJson);
  store.saveStaticAnalysis(staticResult);
  return reply.code(201).send(staticResult);
});

// --- Advanced Binary Intelligence Routes ---

app.get("/api/binary/analyses", async () => ({
  analyses: store.listBinaryAnalyses(),
}));

app.get("/api/binary/analyses/:id", async (req, reply) => {
  const { id } = req.params as { id: string };
  const record = store.getBinaryAnalysis(id);
  if (!record) return reply.code(404).send({ error: "Binary analysis not found." });
  return record.result;
});

app.get("/api/binary/:id/hex", async (req, reply) => {
  const { id } = req.params as { id: string };
  const q = req.query as { offset?: string; length?: string };
  const record = store.getBinaryAnalysis(id);
  if (!record) return reply.code(404).send({ error: "Binary analysis not found." });
  if (!existsSync(record.localPath)) {
    return reply.code(404).send({ error: "Binary file no longer exists on disk." });
  }
  const offset = Math.max(0, Number.parseInt(String(q.offset ?? "0"), 10) || 0);
  const length = Math.min(4096, Math.max(16, Number.parseInt(String(q.length ?? "256"), 10) || 256));
  return readHexWindow(id, record.localPath, offset, length);
});

app.post("/api/binary/analyze", async (req, reply) => {
  const data = await req.file({ limits: { fileSize: config.maxUploadBytes } });
  if (!data) return reply.code(400).send({ error: "No binary file uploaded." });

  const safeName = sanitizeFilename(data.filename || "binary.bin");
  const destPath = join(config.artifactsDir, `${Date.now()}-${randomUUID().slice(0, 8)}-${safeName}`);
  await pipeline(data.file, createWriteStream(destPath));
  if (data.file.truncated) {
    try { unlinkSync(destPath); } catch {}
    return reply.code(413).send({ error: `Binary exceeds size limit (${config.maxUploadBytes} bytes).` });
  }

  try {
    const res = analyzeBinaryFile(destPath, data.filename || safeName);
    const project = store.createProject({
      name: data.filename || safeName,
      description: `${res.format.toUpperCase()} ${res.architecture} binary intelligence`,
      targetType: res.format === "elf" ? "elf" : res.format === "pe" ? "pe" : "file",
      primarySha256: res.file.sha256,
      authorizedNote: "Authorized offline binary upload",
    });
    const { user: binUser } = getRequestUser(req);
    if (binUser) store.setProjectOwner(project.id, binUser.id);
    res.projectId = project.id;
    store.saveBinaryAnalysis(res, destPath);
    return reply.code(201).send(res);
  } catch (err) {
    try { unlinkSync(destPath); } catch {}
    return reply.code(500).send({ error: err instanceof Error ? err.message : "Binary analysis failed." });
  }
});

app.post("/api/binary/analyze-local", async (req, reply) => {
  const schema = z.object({ path: z.string().min(1), authorized: z.literal(true) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide an existing path and authorized: true." });
  const targetPath = parsed.data.path.trim();
  const pathCheck = isSafeAbsoluteInputPath(targetPath);
  if (!pathCheck.ok) {
    return reply.code(400).send({ error: pathCheck.reason ?? "Unsafe path rejected.", code: "UNSAFE_PATH" });
  }
  if (!existsSync(targetPath)) return reply.code(404).send({ error: `File not found: ${targetPath}` });

  const res = analyzeBinaryFile(targetPath, basename(targetPath));
  const project = store.createProject({
    name: basename(targetPath),
    description: `${res.format.toUpperCase()} ${res.architecture} local binary`,
    targetType: res.format === "elf" ? "elf" : res.format === "pe" ? "pe" : "file",
    primarySha256: res.file.sha256,
    authorizedNote: "Authorized local binary analysis",
  });
  const { user: binLocalUser } = getRequestUser(req);
  if (binLocalUser) store.setProjectOwner(project.id, binLocalUser.id);
  res.projectId = project.id;
  store.saveBinaryAnalysis(res, targetPath);
  return reply.code(201).send(res);
});

app.get("/api/binary/compare", async () => ({
  comparisons: store.listComparisons(),
}));

// --- Unified Real-File Software Comparison Routes ---

app.get("/api/software-compare", async () => ({
  comparisons: store.listComparisons(),
}));

app.get("/api/software-compare/:id", async (req, reply) => {
  const { id } = req.params as { id: string };
  const record = store.getComparison(id);
  if (!record) return reply.code(404).send({ error: "Comparison not found." });
  return record;
});

app.get("/api/software-compare/:id/report", async (req, reply) => {
  const { id } = req.params as { id: string };
  const format = String((req.query as { format?: string }).format ?? "markdown").toLowerCase();
  const record = store.getComparison(id) as SoftwareComparisonResult | null;
  if (!record) return reply.code(404).send({ error: "Comparison not found." });
  if (format === "json") {
    reply.header("Content-Disposition", `attachment; filename="xray-comparison-${id}.json"`);
    return record;
  }
  const md = buildComparisonMarkdown(record);
  reply.header("Content-Type", "text/markdown; charset=utf-8");
  reply.header("Content-Disposition", `attachment; filename="xray-comparison-${id}.md"`);
  return md;
});

app.post("/api/software-compare/upload", async (req, reply) => {
  const saved: Array<{ field: string; filename: string; path: string }> = [];
  try {
    const parts = req.parts({ limits: { fileSize: config.maxUploadBytes, files: 2 } });
    for await (const part of parts) {
      if (part.type !== "file") continue;
      const safe = sanitizeFilename(part.filename || "artifact.bin");
      const dest = join(config.artifactsDir, `cmp-${Date.now()}-${randomUUID().slice(0, 8)}-${safe}`);
      await pipeline(part.file, createWriteStream(dest));
      if (part.file.truncated) {
        return reply.code(413).send({ error: "One of the uploaded files exceeds the maximum size limit." });
      }
      saved.push({ field: part.fieldname, filename: part.filename || safe, path: dest });
    }

    if (saved.length < 2) {
      return reply.code(400).send({ error: "Upload two files ('left' and 'right') to compare." });
    }

    const leftFile = saved.find((s) => s.field === "left") ?? saved[0];
    const rightFile = saved.find((s) => s.field === "right") ?? saved[1];

    const isApkPair =
      leftFile.filename.toLowerCase().endsWith(".apk") &&
      rightFile.filename.toLowerCase().endsWith(".apk");

    let cmp: SoftwareComparisonResult;
    if (isApkPair) {
      const [lApk, rApk] = await Promise.all([
        analyzeApkFile({ filePath: leftFile.path, originalName: leftFile.filename, rea }),
        analyzeApkFile({ filePath: rightFile.path, originalName: rightFile.filename, rea }),
      ]);
      const lSta = runAdvancedStaticAnalysisOnApk(leftFile.path, lApk);
      const rSta = runAdvancedStaticAnalysisOnApk(rightFile.path, rApk);
      cmp = compareApkContents(lApk, rApk, lSta, rSta);
    } else {
      const lBin = analyzeBinaryFile(leftFile.path, leftFile.filename);
      const rBin = analyzeBinaryFile(rightFile.path, rightFile.filename);
      cmp = compareBinaryContents(lBin, rBin);
    }

    store.saveComparison(cmp);
    return reply.code(201).send(cmp);
  } catch (err) {
    if (err instanceof ApkValidationError) {
      return reply.code(400).send({ error: err.message, code: err.code });
    }
    app.log.error(err);
    return reply.code(500).send({ error: err instanceof Error ? err.message : "Comparison failed." });
  } finally {
    // Clean up temporary comparison uploads
    for (const s of saved) {
      try { unlinkSync(s.path); } catch {}
    }
  }
});

app.post("/api/software-compare/existing", async (req, reply) => {
  const schema = z.object({
    kind: z.enum(["apk", "binary"]),
    leftId: z.string().min(1),
    rightId: z.string().min(1),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide kind ('apk'|'binary'), leftId, and rightId." });

  if (parsed.data.kind === "apk") {
    const lApk = store.getApkAnalysis(parsed.data.leftId) as ApkAnalysisResult | null;
    const rApk = store.getApkAnalysis(parsed.data.rightId) as ApkAnalysisResult | null;
    if (!lApk || !rApk) return reply.code(404).send({ error: "One or both APK analyses not found." });
    const statics = store.listStaticAnalyses();
    const lStaMeta = statics.find((s) => s.apkAnalysisId === lApk.id);
    const rStaMeta = statics.find((s) => s.apkAnalysisId === rApk.id);
    const lSta = lStaMeta ? (store.getStaticAnalysis(lStaMeta.id) as StaticAnalysisResult | null) : null;
    const rSta = rStaMeta ? (store.getStaticAnalysis(rStaMeta.id) as StaticAnalysisResult | null) : null;
    const cmp = compareApkContents(lApk, rApk, lSta, rSta);
    store.saveComparison(cmp);
    return reply.code(201).send(cmp);
  }

  const lBin = store.getBinaryAnalysis(parsed.data.leftId);
  const rBin = store.getBinaryAnalysis(parsed.data.rightId);
  if (!lBin || !rBin) return reply.code(404).send({ error: "One or both binary analyses not found." });
  const cmp = compareBinaryContents(
    lBin.result as unknown as BinaryAnalysisResult,
    rBin.result as unknown as BinaryAnalysisResult
  );
  store.saveComparison(cmp);
  return reply.code(201).send(cmp);
});

app.post("/api/binary/compare", async (req, reply) => {
  const schema = z.object({ leftId: z.string().min(1), rightId: z.string().min(1) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide leftId and rightId." });
  const left = store.getBinaryAnalysis(parsed.data.leftId);
  const right = store.getBinaryAnalysis(parsed.data.rightId);
  if (!left || !right) return reply.code(404).send({ error: "One or both binary analyses not found." });
  return compareBinaryMetadata(
    left.result as unknown as BinaryAnalysisResult,
    right.result as unknown as BinaryAnalysisResult
  );
});

app.post("/api/apk/analyze", async (req, reply) => {
  const data = await req.file({ limits: { fileSize: DEFAULT_APK_ZIP_LIMITS.maxFileBytes } });
  if (!data) return reply.code(400).send({ error: "No APK file uploaded." });

  const lowerName = (data.filename || "").toLowerCase();
  if (!lowerName.endsWith(".apk") && !lowerName.endsWith(".aab") && !lowerName.endsWith(".zip")) {
    // Still save briefly to inspect magic? Better to reject clearly with hint
    data.file.resume();
    return reply.code(400).send({
      error: "Invalid file extension. Upload an Android .apk or .aab file.",
      code: "INVALID_EXTENSION",
    });
  }

  const safeName = sanitizeFilename(data.filename || "upload.apk");
  const diskName = `${Date.now()}-${randomUUID().slice(0, 8)}-${safeName}`;
  const destPath = join(config.artifactsDir, diskName);

  await pipeline(data.file, createWriteStream(destPath));
  if (data.file.truncated) {
    try { unlinkSync(destPath); } catch {}
    return reply.code(413).send({
      error: `APK exceeds size limit (${Math.round(DEFAULT_APK_ZIP_LIMITS.maxFileBytes / (1024 * 1024))} MB).`,
      code: "FILE_TOO_LARGE",
    });
  }

  try {
    const out = await runAndPersistApkAnalysis(destPath, data.filename || safeName, "upload");
    const { user: apkUser } = getRequestUser(req);
    if (apkUser) store.setProjectOwner(out.project.id, apkUser.id);
    return reply.code(201).send(out);
  } catch (err) {
    // Remove invalid/rejected upload immediately so untrusted junk isn't retained
    try { unlinkSync(destPath); } catch {}
    if (err instanceof ApkValidationError) {
      return reply.code(400).send({ error: err.message, code: err.code });
    }
    app.log.error(err);
    return reply.code(500).send({ error: err instanceof Error ? err.message : "APK analysis failed." });
  }
});

app.post("/api/apk/analyze-local", async (req, reply) => {
  const schema = z.object({
    path: z.string().min(1),
    authorized: z.literal(true),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: "Provide an existing absolute .apk path and authorized: true." });
  }
  const targetPath = parsed.data.path.trim();
  const pathCheck = isSafeAbsoluteInputPath(targetPath);
  if (!pathCheck.ok) {
    return reply.code(400).send({ error: pathCheck.reason ?? "Unsafe path rejected.", code: "UNSAFE_PATH" });
  }
  if (!existsSync(targetPath)) {
    return reply.code(404).send({ error: `File not found: ${targetPath}` });
  }
  try {
    const out = await runAndPersistApkAnalysis(targetPath, basename(targetPath), "local-path");
    const { user: apkLocalUser } = getRequestUser(req);
    if (apkLocalUser) store.setProjectOwner(out.project.id, apkLocalUser.id);
    return reply.code(201).send(out);
  } catch (err) {
    if (err instanceof ApkValidationError) {
      return reply.code(400).send({ error: err.message, code: err.code });
    }
    app.log.error(err);
    return reply.code(500).send({ error: err instanceof Error ? err.message : "APK analysis failed." });
  }
});

app.get("/api/intelligence/libraries", async () => ({
  items: store.listAllLibraryIntelligence(),
}));

app.get("/api/engine/status", async (req) => {
  const q = req.query as { refresh?: string };
  return rea.getEngineStatus(q.refresh === "1" || q.refresh === "true");
});

app.get("/api/overview", async () => store.getOverview());

// --- Server-Sent Events (Live Job & Evidence Updates) ---

app.get("/api/events", async (req, reply) => {
  reply.raw.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    Connection: "keep-alive",
    "Access-Control-Allow-Origin": "*",
  });
  reply.raw.write(`event: connected\ndata: ${JSON.stringify({ ok: true, time: new Date().toISOString() })}\n\n`);

  const onEvent = (evt: { type: string; data: unknown; timestamp: string }) => {
    reply.raw.write(`event: ${evt.type}\ndata: ${JSON.stringify(evt)}\n\n`);
  };
  const keepalive = setInterval(() => {
    reply.raw.write(`: keepalive\n\n`);
  }, 15_000);

  runner.on("event", onEvent);
  req.raw.on("close", () => {
    clearInterval(keepalive);
    runner.off("event", onEvent);
  });
});

// --- Projects (Owner-Isolated when authenticated) ---

app.get("/api/projects", async (req) => {
  const { user } = getRequestUser(req);
  if (user) {
    return { projects: store.listProjectSummariesForUser(user.id, user.accessRole === "admin") };
  }
  return { projects: store.listProjectSummariesForUser(null, false) };
});

app.get("/api/projects/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const project = store.getProject(id);
  if (!project) return reply.code(404).send({ error: "Project not found" });

  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    store.logAudit({ userId: user?.id, userEmail: user?.email, action: "auth.denied", resourceType: "project", resourceId: id, ipAddress: getClientIp(req), detail: "Read denied" });
    return reply.code(403).send({ error: "You do not have permission to access this investigation." });
  }

  const artifacts = store.listArtifactsByProject(id);
  const jobs = store.listJobsByProject(id);
  const evidence = store.listEvidenceByProject(id);
  const findings = store.listFindingsByProject(id);
  const unknowns = store.listUnknownsByProject(id);
  const copilotMessages = store.listCopilotMessages(id);
  const recommendedPlan = artifacts[0] ? buildScanPlan(artifacts[0]) : [];

  return {
    project,
    artifacts,
    jobs,
    evidence,
    findings,
    unknowns,
    copilotMessages,
    recommendedPlan,
  };
});

app.delete("/api/projects/:id", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to delete this investigation." });
  }
  if (user?.accessRole === "viewer") return reply.code(403).send({ error: "Viewer role cannot delete investigations." });
  const deleted = store.deleteProject(id);
  if (!deleted) return reply.code(404).send({ error: "Project not found" });
  store.logAudit({ userId: user?.id, userEmail: user?.email, action: "project.delete", resourceType: "project", resourceId: id, ipAddress: getClientIp(req) });
  return { deleted: true };
});

// --- Intake: Upload File ---

app.post("/api/scans/upload", async (req, reply) => {
  const data = await req.file();
  if (!data) return reply.code(400).send({ error: "No file uploaded." });

  const fields = data.fields as Record<string, { value?: string } | undefined>;
  const projectName = String(fields.projectName?.value ?? "").trim() || data.filename;
  const description = String(fields.description?.value ?? "").trim();
  const authorizedNote =
    String(fields.authorizedNote?.value ?? "").trim() || "Owner-authorized local upload";

  const safeName = sanitizeFilename(data.filename || "artifact.bin");
  const diskName = `${Date.now()}-${randomUUID().slice(0, 8)}-${safeName}`;
  const destPath = join(config.artifactsDir, diskName);

  await pipeline(data.file, createWriteStream(destPath));
  if (data.file.truncated) {
    return reply.code(413).send({ error: `File exceeds MAX_UPLOAD_BYTES (${config.maxUploadBytes}).` });
  }

  const stats = statSync(destPath);
  const sha256 = computeFileSha256(destPath);
  const { kind, isDirectory } = detectArtifactKind(destPath, data.filename);

  const project = store.createProject({
    name: projectName,
    description,
    targetType: kind,
    primarySha256: sha256,
    authorizedNote,
  });
  const { user: uploadUser } = getRequestUser(req);
  if (uploadUser) store.setProjectOwner(project.id, uploadUser.id);
  store.logAudit({ userId: uploadUser?.id, userEmail: uploadUser?.email, action: "project.create", resourceType: "project", resourceId: project.id, ipAddress: getClientIp(req), detail: `upload:${data.filename}` });

  const artifact = store.createArtifact({
    projectId: project.id,
    name: data.filename || safeName,
    sha256,
    sizeBytes: stats.size,
    mimeType: data.mimetype || "application/octet-stream",
    detectedKind: kind,
    localPath: destPath,
    isDirectory,
    sourceMode: "upload",
  });

  const jobs = runner.enqueueScanPlan(artifact);
  return reply.code(201).send({ project, artifact, jobs });
});

// --- Intake: Local File or Directory Scan ---

const localScanSchema = z.object({
  path: z.string().min(1),
  projectName: z.string().optional(),
  description: z.string().optional(),
  authorized: z.literal(true),
});

app.post("/api/scans/local", async (req, reply) => {
  const parsed = localScanSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({
      error: "Invalid request. Provide an absolute existing path and confirm authorized: true.",
      issues: parsed.error.issues,
    });
  }

  const targetPath = parsed.data.path.trim();
  const pathCheck = isSafeAbsoluteInputPath(targetPath);
  if (!pathCheck.ok) {
    return reply.code(400).send({ error: pathCheck.reason ?? "Unsafe path rejected." });
  }
  if (!existsSync(targetPath)) {
    return reply.code(404).send({ error: `Path does not exist: ${targetPath}` });
  }

  const stats = statSync(targetPath);
  const name = basename(targetPath) || targetPath;
  const { kind, isDirectory } = detectArtifactKind(targetPath, name);
  const sha256 = isDirectory
    ? createHash("sha256").update(`dir:${targetPath}:${stats.mtimeMs}`).digest("hex")
    : computeFileSha256(targetPath);

  const project = store.createProject({
    name: parsed.data.projectName?.trim() || name,
    description: parsed.data.description?.trim() || `Local ${isDirectory ? "directory" : "file"} scan of ${name}`,
    targetType: kind,
    primarySha256: sha256,
    authorizedNote: "Explicitly authorized local target scan",
  });
  const { user: scanLocalUser } = getRequestUser(req);
  if (scanLocalUser) store.setProjectOwner(project.id, scanLocalUser.id);

  const artifact = store.createArtifact({
    projectId: project.id,
    name,
    sha256,
    sizeBytes: isDirectory ? 0 : stats.size,
    mimeType: isDirectory ? "inode/directory" : "application/octet-stream",
    detectedKind: kind,
    localPath: targetPath,
    isDirectory,
    sourceMode: "local-path",
  });

  const jobs = runner.enqueueScanPlan(artifact);
  return reply.code(201).send({ project, artifact, jobs });
});

// --- Re-run single safe tool on an artifact ---

const rerunSchema = z.object({
  artifactId: z.string().min(1),
  toolName: z.enum([
    "inspect_byte_entropy",
    "inspect_file_strings",
    "audit_release_exposure",
    "analyze_javascript_application",
    "inspect_apk_signature",
    "inspect_binary_hardening",
    "inspect_pe_imports",
    "inspect_managed_artifact",
    "identify_native_toolchain",
    "inspect_web_network_capture",
  ]),
  args: z.record(z.unknown()).optional(),
});

app.post("/api/projects/:id/jobs", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const project = store.getProject(id);
  if (!project) return reply.code(404).send({ error: "Project not found" });
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to run jobs on this investigation." });
  }
  if (user?.accessRole === "viewer") {
    return reply.code(403).send({ error: "Viewer role cannot enqueue jobs." });
  }

  const parsed = rerunSchema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid tool request", issues: parsed.error.issues });

  const artifact = store.getArtifact(parsed.data.artifactId);
  if (!artifact || artifact.projectId !== id) {
    return reply.code(404).send({ error: "Artifact not found in project" });
  }

  const defaultArgs =
    parsed.data.toolName === "analyze_javascript_application"
      ? { input_path: artifact.localPath, detail: "summary" }
      : { path: artifact.localPath };
  const job = runner.enqueueSingleTool(id, artifact, parsed.data.toolName, {
    ...defaultArgs,
    ...(parsed.data.args ?? {}),
  });
  return reply.code(201).send({ job });
});

// --- Evidence Viewer ---

app.get("/api/evidence/:evidenceId", async (req, reply) => {
  const { evidenceId } = req.params as { evidenceId: string };
  const summary = store.getEvidenceSummary(evidenceId);
  if (!summary) return reply.code(404).send({ error: "Evidence record not found" });
  const full = store.getEvidenceFullPayload(evidenceId);
  return { summary, full };
});

// --- Unknown status update ---

app.patch("/api/unknowns/:id", async (req, reply) => {
  const { id } = req.params as { id: string };
  const body = req.body as { status?: string };
  if (body?.status !== "open" && body?.status !== "resolved" && body?.status !== "accepted") {
    return reply.code(400).send({ error: "Status must be open, resolved, or accepted." });
  }
  const updated = store.updateUnknownStatus(id, body.status);
  if (!updated) return reply.code(404).send({ error: "Unknown record not found." });
  return { unknown: updated };
});

// --- Compare Two Projects ---

const compareSchema = z.object({
  leftProjectId: z.string().min(1),
  rightProjectId: z.string().min(1),
});

app.post("/api/compare", async (req, reply) => {
  const parsed = compareSchema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide leftProjectId and rightProjectId." });

  const left = store.getProject(parsed.data.leftProjectId);
  const right = store.getProject(parsed.data.rightProjectId);
  if (!left || !right) return reply.code(404).send({ error: "One or both projects were not found." });

  const leftEv = store.listEvidenceByProject(left.id);
  const rightEv = store.listEvidenceByProject(right.id);
  const leftEntropy = leftEv.find((e) => e.operation === "inspect_byte_entropy")?.summary.file_entropy;
  const rightEntropy = rightEv.find((e) => e.operation === "inspect_byte_entropy")?.summary.file_entropy;

  const leftFindings = store.listFindingsByProject(left.id);
  const rightFindings = store.listFindingsByProject(right.id);
  const leftKeys = new Set(leftFindings.map((f) => `${f.ruleId}:${f.location}`));
  const rightKeys = new Set(rightFindings.map((f) => `${f.ruleId}:${f.location}`));

  const leftUnknowns = store.listUnknownsByProject(left.id).filter((u) => u.status === "open").length;
  const rightUnknowns = store.listUnknownsByProject(right.id).filter((u) => u.status === "open").length;

  const extractStringSet = (evs: typeof leftEv): Set<string> => {
    const strEv = evs.find((e) => e.operation === "inspect_file_strings");
    const sample = Array.isArray(strEv?.summary.sample_strings)
      ? (strEv!.summary.sample_strings as Array<Record<string, unknown>>)
      : [];
    return new Set(sample.map((s) => String(s.value ?? "")).filter(Boolean));
  };
  const leftStrings = extractStringSet(leftEv);
  const rightStrings = extractStringSet(rightEv);

  const lNum = typeof leftEntropy === "number" ? leftEntropy : null;
  const rNum = typeof rightEntropy === "number" ? rightEntropy : null;

  const result: CompareResult = {
    leftProjectId: left.id,
    rightProjectId: right.id,
    leftName: left.name,
    rightName: right.name,
    leftSha256: left.primarySha256,
    rightSha256: right.primarySha256,
    sha256Match: Boolean(left.primarySha256 && right.primarySha256 && left.primarySha256 === right.primarySha256),
    entropyDiff: {
      left: lNum,
      right: rNum,
      delta: lNum !== null && rNum !== null ? Number((rNum - lNum).toFixed(4)) : null,
    },
    findingsDelta: {
      added: rightFindings.filter((f) => !leftKeys.has(`${f.ruleId}:${f.location}`)),
      removed: leftFindings.filter((f) => !rightKeys.has(`${f.ruleId}:${f.location}`)),
      sharedCount: rightFindings.filter((f) => leftKeys.has(`${f.ruleId}:${f.location}`)).length,
    },
    unknownsCountDiff: {
      left: leftUnknowns,
      right: rightUnknowns,
      delta: rightUnknowns - leftUnknowns,
    },
    stringsDiff: {
      addedSample: [...rightStrings].filter((s) => !leftStrings.has(s)).slice(0, 15),
      removedSample: [...leftStrings].filter((s) => !rightStrings.has(s)).slice(0, 15),
      leftCount: leftStrings.size,
      rightCount: rightStrings.size,
    },
    reaCompareEvidenceId: null,
    reaCompareSummary: null,
  };

  return result;
});

// --- X-RAY COPILOT (Interchangeable AI Providers, Encrypted Keys & Contextual Chat) ---

function canManageCopilotConfig(req: { headers: Record<string, unknown> }): { ok: boolean; status?: number; error?: string; user: ReturnType<typeof getRequestUser>["user"] } {
  const { user } = getRequestUser(req);
  const existingUsers = store.listAllUsers();
  if (existingUsers.length === 0) {
    // Single-operator local mode before any account is created
    return { ok: true, user: null };
  }
  if (!user) return { ok: false, status: 401, error: "Sign in as an administrator to modify AI provider settings.", user: null };
  if (user.accessRole !== "admin") return { ok: false, status: 403, error: "Administrator role required to modify AI provider settings.", user };
  return { ok: true, user };
}

app.get("/api/copilot/providers", async () => {
  return getPublicProvidersConfig(config, store);
});

app.put("/api/copilot/config", async (req, reply) => {
  const guard = canManageCopilotConfig(req);
  if (!guard.ok) return reply.code(guard.status ?? 403).send({ error: guard.error });
  const schema = z.object({
    activeProvider: z.enum(["deterministic", "gemini", "openai-compat", "anthropic"]),
    provider: z.enum(["gemini", "openai-compat", "anthropic"]).optional(),
    model: z.string().max(120).optional(),
    baseUrl: z.string().max(300).optional(),
    apiKey: z.string().max(500).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Invalid provider configuration." });
  try {
    const out = saveCopilotProviderConfig(config, store, parsed.data);
    store.logAudit({
      userId: guard.user?.id,
      userEmail: guard.user?.email,
      action: "copilot.config_update",
      resourceType: "copilot_provider",
      resourceId: parsed.data.provider ?? parsed.data.activeProvider,
      ipAddress: getClientIp(req),
      detail: `active=${parsed.data.activeProvider}${parsed.data.apiKey ? " (key rotated)" : ""}`,
    });
    return out;
  } catch (err) {
    return reply.code(400).send({ error: err instanceof Error ? err.message : "Failed to save provider config." });
  }
});

app.delete("/api/copilot/config/key/:provider", async (req, reply) => {
  const guard = canManageCopilotConfig(req);
  if (!guard.ok) return reply.code(guard.status ?? 403).send({ error: guard.error });
  const { provider } = req.params as { provider: string };
  if (provider !== "gemini" && provider !== "openai-compat" && provider !== "anthropic") {
    return reply.code(400).send({ error: "Invalid provider ID." });
  }
  const out = deleteStoredProviderKey(config, store, provider);
  store.logAudit({
    userId: guard.user?.id,
    userEmail: guard.user?.email,
    action: "copilot.key_deleted",
    resourceType: "copilot_provider",
    resourceId: provider,
    ipAddress: getClientIp(req),
  });
  return out;
});

app.post("/api/copilot/config/test", async (req, reply) => {
  const guard = canManageCopilotConfig(req);
  if (!guard.ok) return reply.code(guard.status ?? 403).send({ error: guard.error });
  const body = (req.body ?? {}) as { provider?: string };
  const valid = ["deterministic", "gemini", "openai-compat", "anthropic"];
  const override = body.provider && valid.includes(body.provider) ? (body.provider as "deterministic" | "gemini" | "openai-compat" | "anthropic") : undefined;
  return testProviderConnection(config, store, override);
});

app.get("/api/copilot/context-summary", async (req, reply) => {
  const { user } = getRequestUser(req);
  const q = req.query as { projectId?: string; comparisonId?: string };
  const projectId = q.projectId?.trim() || null;
  if (projectId) {
    const owner = store.getProjectOwner(projectId);
    if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
      return reply.code(403).send({ error: "You do not have permission to access this investigation." });
    }
  }
  const ctx = assembleCopilotContext(store, {
    projectId,
    comparisonId: q.comparisonId?.trim() || null,
  });
  return ctx.summary;
});

app.get("/api/copilot/conversations", async (req) => {
  const { user } = getRequestUser(req);
  const all = store.listCopilotConversations();
  const visible = all.filter((c) => {
    const owner = store.getProjectOwner(c.projectId);
    if (!owner) return true;
    return Boolean(user && (user.id === owner || user.accessRole === "admin"));
  });
  return { conversations: visible };
});

app.get("/api/projects/:id/copilot", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const project = store.getProject(id);
  if (!project) return reply.code(404).send({ error: "Project not found." });
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to access this investigation." });
  }
  const ctx = assembleCopilotContext(store, { projectId: id });
  return {
    messages: store.listCopilotMessages(id),
    contextSummary: ctx.summary,
  };
});

app.delete("/api/projects/:id/copilot", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to clear this investigation's chat." });
  }
  if (user?.accessRole === "viewer") return reply.code(403).send({ error: "Viewer role cannot clear conversations." });
  const deleted = store.clearCopilotMessages(id);
  return { cleared: true, deleted };
});

app.post("/api/copilot/ask", async (req, reply) => {
  const { user } = getRequestUser(req);
  const schema = z.object({
    projectId: z.string().nullable().optional(),
    comparisonId: z.string().nullable().optional(),
    question: z.string().min(1).max(4000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "Provide a non-empty question (max 4,000 chars)." });
  const projectId = parsed.data.projectId || null;
  if (projectId) {
    const owner = store.getProjectOwner(projectId);
    if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
      return reply.code(403).send({ error: "You do not have permission to access this investigation." });
    }
  }
  try {
    return await askCopilot(config, store, {
      projectId,
      comparisonId: parsed.data.comparisonId || null,
      question: parsed.data.question,
    });
  } catch (err) {
    return reply.code(404).send({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post("/api/projects/:id/copilot", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to access this investigation." });
  }
  const body = req.body as { question?: string; comparisonId?: string };
  const question = String(body?.question ?? "").trim();
  if (!question) return reply.code(400).send({ error: "Question is required." });

  try {
    return await askCopilot(config, store, {
      projectId: id,
      comparisonId: body?.comparisonId || null,
      question,
    });
  } catch (err) {
    return reply.code(404).send({ error: err instanceof Error ? err.message : String(err) });
  }
});

// --- Report Export ---

app.get("/api/projects/:id/report", async (req, reply) => {
  const { user } = getRequestUser(req);
  const { id } = req.params as { id: string };
  const format = String((req.query as { format?: string }).format ?? "markdown").toLowerCase();
  const project = store.getProject(id);
  if (!project) return reply.code(404).send({ error: "Project not found" });
  const owner = store.getProjectOwner(id);
  if (owner && (!user || (user.id !== owner && user.accessRole !== "admin"))) {
    return reply.code(403).send({ error: "You do not have permission to export this investigation." });
  }

  if (format === "json") {
    reply.header("Content-Disposition", `attachment; filename="${sanitizeFilename(project.name)}-xray-report.json"`);
    return buildJsonReport(store, id);
  }

  const md = buildMarkdownReport(store, id);
  reply.header("Content-Type", "text/markdown; charset=utf-8");
  reply.header("Content-Disposition", `attachment; filename="${sanitizeFilename(project.name)}-xray-report.md"`);
  return md;
});

// --- Static Web UI Serving (single-port production experience) ---

if (existsSync(config.webDistDir)) {
  await app.register(fastifyStatic, {
    root: config.webDistDir,
    prefix: "/",
  });
  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith("/api/")) {
      return reply.code(404).send({ error: "API route not found" });
    }
    const indexPath = join(config.webDistDir, "index.html");
    if (existsSync(indexPath)) {
      reply.type("text/html").send(readFileSync(indexPath));
      return;
    }
    return reply.code(404).send({ error: "Frontend build not found. Run npm run build first." });
  });
}

// Graceful shutdown
const shutdown = async () => {
  await rea.stop();
  store.close();
  await app.close();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());

await app.listen({ host: config.host, port: config.port });
console.log(`PROJECT X-RAY API listening at http://${config.host}:${config.port}`);
console.log(`REA source: ${config.reaCommand.source} (${config.reaCommand.resolvedPath ?? "npx"})`);
console.log(`Copilot mode: ${config.copilot.provider}`);
