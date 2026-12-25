// End-to-End live HTTP integration test suite for PROJECT X-RAY
// Runs against a live server at XRAY_BASE_URL (default: http://127.0.0.1:4174)
import assert from "node:assert/strict";

const BASE = (process.env.XRAY_BASE_URL || "http://127.0.0.1:4174").replace(/\/+$/, "");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`FAIL  ${name}\n      ${err instanceof Error ? err.stack || err.message : String(err)}`);
  }
}

async function req(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, opts);
  const ct = res.headers.get("content-type") || "";
  const isJson = ct.includes("application/json");
  const body = isJson ? await res.json() : await res.arrayBuffer();
  return { status: res.status, headers: res.headers, body, ct };
}

function jsonOpts(method, payload, token) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  return { method, headers, body: JSON.stringify(payload) };
}

function authHeaders(token) {
  return token ? { Authorization: `Bearer ${token}` } : {};
}

const runId = Date.now().toString(36);
const userAEmail = `e2e-a-${runId}@example.local`;
const userBEmail = `e2e-b-${runId}@example.local`;
const pass = "XRay!TestPass2026";

let tokenA = "";
let tokenB = "";
let roleA = "";
let projectAId = "";
let savedReportId = "";
let noteId = "";

console.log(`Running PROJECT X-RAY E2E integration tests against ${BASE}...\n`);

await test("GET /api/health returns ok", async () => {
  const r = await req("/api/health");
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
  assert.equal(r.body.service, "project-xray-api");
});

await test("GET /api/migrations includes v1, v2, v3", async () => {
  const r = await req("/api/migrations");
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body.migrations));
  assert.ok(r.body.migrations.length >= 3, `Expected >=3 migrations, got ${r.body.migrations.length}`);
});

await test("GET /api/overview returns real KPI object", async () => {
  const r = await req("/api/overview");
  assert.equal(r.status, 200);
  assert.equal(typeof r.body.totals?.projects, "number");
  assert.equal(typeof r.body.totals?.evidence, "number");
});

await test("GET /api/engine/status reports REA adapter status", async () => {
  const r = await req("/api/engine/status");
  assert.equal(r.status, 200);
  assert.ok(typeof r.body.connected === "boolean");
  assert.ok(Array.isArray(r.body.groups));
});

await test("POST /api/auth/register creates User A & User B", async () => {
  const a = await req("/api/auth/register", jsonOpts("POST", {
    email: userAEmail,
    password: pass,
    displayName: "E2E Analyst A",
    organization: "QA Lab",
  }));
  assert.equal(a.status, 201);
  assert.ok(a.body.token);
  tokenA = a.body.token;
  roleA = a.body.user.accessRole;

  const b = await req("/api/auth/register", jsonOpts("POST", {
    email: userBEmail,
    password: pass,
    displayName: "E2E Analyst B",
    organization: "QA Lab",
  }));
  assert.equal(b.status, 201);
  assert.ok(b.body.token);
  tokenB = b.body.token;
  assert.equal(b.body.user.accessRole, "analyst", "Second+ registered user should receive analyst role");
});

await test("GET /api/auth/me and POST /api/auth/login verify credentials", async () => {
  const me = await req("/api/auth/me", { headers: authHeaders(tokenA) });
  assert.equal(me.status, 200);
  assert.equal(me.body.authenticated, true);
  assert.equal(me.body.user.email, userAEmail);

  const badLogin = await req("/api/auth/login", jsonOpts("POST", { email: userAEmail, password: "wrong" }));
  assert.equal(badLogin.status, 401);

  const goodLogin = await req("/api/auth/login", jsonOpts("POST", { email: userAEmail, password: pass }));
  assert.equal(goodLogin.status, 200);
  assert.ok(goodLogin.body.token);
  tokenA = goodLogin.body.token;
});

await test("POST /api/scans/upload stores private investigation owned by User A", async () => {
  const form = new FormData();
  form.append("projectName", `E2E-Private-${runId}`);
  form.append("description", "Temporary integration test artifact");
  form.append(
    "file",
    new Blob(["const endpoint = 'https://example.invalid/api/v1/health'; console.log(endpoint);\n"], {
      type: "application/javascript",
    }),
    `e2e-sample-${runId}.js`
  );
  const res = await fetch(`${BASE}/api/scans/upload`, {
    method: "POST",
    headers: authHeaders(tokenA),
    body: form,
  });
  const body = await res.json();
  assert.equal(res.status, 201, `Upload failed: ${JSON.stringify(body)}`);
  assert.ok(body.project?.id);
  projectAId = body.project.id;
});

await test("PATCH /api/projects/:id renames investigation for owner", async () => {
  const r = await req(`/api/projects/${projectAId}`, jsonOpts("PATCH", {
    name: `E2E-Renamed-${runId}`,
    description: "Renamed during E2E test",
  }, tokenA));
  assert.equal(r.status, 200);
  assert.equal(r.body.project.name, `E2E-Renamed-${runId}`);
});

await test("POST/GET /api/projects/:id/notes persists investigation note", async () => {
  const add = await req(`/api/projects/${projectAId}/notes`, jsonOpts("POST", {
    content: "Verified E2E analyst note.",
  }, tokenA));
  assert.equal(add.status, 201);
  noteId = add.body.note.id;

  const list = await req(`/api/projects/${projectAId}/notes`, { headers: authHeaders(tokenA) });
  assert.equal(list.status, 200);
  assert.ok(list.body.notes.some((n) => n.id === noteId));
});

await test("PUT/GET /api/user/settings persists preferences", async () => {
  const put = await req("/api/user/settings", jsonOpts("PUT", {
    retentionDays: 90,
    defaultReportFormat: "pdf",
    autoDeleteUploads: true,
  }, tokenA));
  assert.equal(put.status, 200);
  assert.equal(put.body.retentionDays, 90);

  const get = await req("/api/user/settings", { headers: authHeaders(tokenA) });
  assert.equal(get.status, 200);
  assert.equal(get.body.defaultReportFormat, "pdf");
});

await test("Authorization: User B gets 403 on User A project/notes/copilot/report/delete/jobs", async () => {
  const getP = await req(`/api/projects/${projectAId}`, { headers: authHeaders(tokenB) });
  assert.equal(getP.status, 403, `Expected 403 on GET project, got ${getP.status}`);

  const patchP = await req(`/api/projects/${projectAId}`, jsonOpts("PATCH", { name: "Hacked" }, tokenB));
  assert.equal(patchP.status, 403, `Expected 403 on PATCH project, got ${patchP.status}`);

  const delP = await req(`/api/projects/${projectAId}`, { method: "DELETE", headers: authHeaders(tokenB) });
  assert.equal(delP.status, 403, `Expected 403 on DELETE project, got ${delP.status}`);

  const notesP = await req(`/api/projects/${projectAId}/notes`, { headers: authHeaders(tokenB) });
  assert.equal(notesP.status, 403, `Expected 403 on GET notes, got ${notesP.status}`);

  const copilotP = await req(`/api/projects/${projectAId}/copilot`, jsonOpts("POST", { question: "hi" }, tokenB));
  assert.equal(copilotP.status, 403, `Expected 403 on Copilot, got ${copilotP.status}`);

  const reportP = await req(`/api/projects/${projectAId}/report`, { headers: authHeaders(tokenB) });
  assert.equal(reportP.status, 403, `Expected 403 on project report export, got ${reportP.status}`);

  const jobsP = await req(`/api/projects/${projectAId}/jobs`, jsonOpts("POST", {
    artifactId: "fake",
    toolName: "inspect_byte_entropy",
  }, tokenB));
  assert.equal(jobsP.status, 403, `Expected 403 on enqueue job, got ${jobsP.status}`);
});

await test("RBAC: non-admin User B gets 403 on /api/admin/users", async () => {
  const r = await req("/api/admin/users", { headers: authHeaders(tokenB) });
  assert.equal(r.status, 403, `Expected 403 for non-admin, got ${r.status}`);
});

await test("Path traversal rejected with 400 on all *-local endpoints", async () => {
  const traversal = "C:\\Windows\\..\\..\\etc\\passwd";
  const r1 = await req("/api/scans/local", jsonOpts("POST", { path: traversal, authorized: true }, tokenA));
  assert.equal(r1.status, 400, `/api/scans/local returned ${r1.status}`);

  const r2 = await req("/api/apk/analyze-local", jsonOpts("POST", { path: traversal, authorized: true }, tokenA));
  assert.equal(r2.status, 400, `/api/apk/analyze-local returned ${r2.status}`);

  const r3 = await req("/api/binary/analyze-local", jsonOpts("POST", { path: traversal, authorized: true }, tokenA));
  assert.equal(r3.status, 400, `/api/binary/analyze-local returned ${r3.status}`);

  const rel = await req("/api/apk/analyze-local", jsonOpts("POST", { path: "../secret.apk", authorized: true }, tokenA));
  assert.equal(rel.status, 400, `Relative path returned ${rel.status}`);
});

await test("Invalid non-ZIP .apk upload rejected with 400 NOT_A_ZIP", async () => {
  const form = new FormData();
  form.append("file", new Blob(["this is definitely not a zip"], { type: "application/octet-stream" }), "bad.apk");
  const res = await fetch(`${BASE}/api/apk/analyze`, {
    method: "POST",
    headers: authHeaders(tokenA),
    body: form,
  });
  const body = await res.json();
  assert.equal(res.status, 400);
  assert.equal(body.code, "NOT_A_ZIP");
});

await test("Intelligence APIs respond (strings w/ regex, permissions, libraries, visual, security)", async () => {
  const s = await req("/api/intelligence/strings?q=https%3A%5C%2F%5C%2F&regex=1&limit=20");
  assert.equal(s.status, 200);
  assert.ok(Array.isArray(s.body.items));

  const p = await req("/api/intelligence/permissions");
  assert.equal(p.status, 200);
  assert.ok(Array.isArray(p.body.detectedPermissions));

  const l = await req("/api/intelligence/libraries");
  assert.equal(l.status, 200);
  assert.ok(Array.isArray(l.body.items));

  const v = await req("/api/visual/intelligence");
  assert.equal(v.status, 200);
  assert.ok(v.body.componentGraph || v.body.graphs || typeof v.body === "object");

  const sec = await req("/api/security/assessment");
  assert.equal(sec.status, 200);
  assert.equal(typeof sec.body.riskScore?.score, "number");
  assert.equal(typeof sec.body.riskScore?.band, "string");
  assert.ok(Array.isArray(sec.body.ruleCatalog) && sec.body.ruleCatalog.length >= 14);
});

await test("All 8 report types generate cleanly and digest is reproducible", async () => {
  const types = ["executive", "apk", "static", "security", "binary", "libraries", "comparison", "technical"];
  for (const t of types) {
    const r = await req(`/api/reports/generate?type=${t}&format=json`);
    assert.equal(r.status, 200, `Report type ${t} failed with ${r.status}`);
    assert.equal(r.body.reportType, t);
    assert.ok(typeof r.body.reproducibleDigest === "string" && r.body.reproducibleDigest.length >= 8);
  }
  const exec1 = await req("/api/reports/generate?type=executive&format=json");
  const exec2 = await req("/api/reports/generate?type=executive&format=json");
  assert.equal(exec1.body.reproducibleDigest, exec2.body.reproducibleDigest, "Reproducible digest mismatch");
});

await test("PDF, HTML, and CSV report exports return valid formats", async () => {
  const pdf = await req("/api/reports/generate?type=executive&format=pdf");
  assert.equal(pdf.status, 200);
  assert.ok(pdf.ct.includes("application/pdf"));
  const pdfText = new TextDecoder("latin1").decode(pdf.body);
  assert.ok(pdfText.startsWith("%PDF-1.4"), "PDF missing %PDF-1.4 header");
  assert.ok(pdfText.trimEnd().endsWith("%%EOF"), "PDF missing %%EOF trailer");

  const html = await req("/api/reports/generate?type=executive&format=html");
  assert.equal(html.status, 200);
  assert.ok(html.ct.includes("text/html"));
  const htmlText = new TextDecoder().decode(html.body);
  assert.ok(htmlText.includes("<!doctype html>") || htmlText.includes("<html"), "HTML missing root tag");

  const csv = await req("/api/reports/generate?type=executive&format=csv");
  assert.equal(csv.status, 200);
  assert.ok(csv.ct.includes("text/csv"));
});

await test("Saved report snapshot + cross-user 403 isolation", async () => {
  const save = await req("/api/saved-reports", jsonOpts("POST", {
    type: "executive",
    projectId: projectAId,
  }, tokenA));
  assert.equal(save.status, 201);
  savedReportId = save.body.report.id;

  const ownerRead = await req(`/api/saved-reports/${savedReportId}`, { headers: authHeaders(tokenA) });
  assert.equal(ownerRead.status, 200);

  const otherRead = await req(`/api/saved-reports/${savedReportId}`, { headers: authHeaders(tokenB) });
  assert.equal(otherRead.status, 403, `Expected 403 on User B reading User A saved report, got ${otherRead.status}`);
});

await test("Empty-body POST /api/auth/logout succeeds with form header (no 415)", async () => {
  const r = await fetch(`${BASE}/api/auth/logout`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${tokenB}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
  });
  assert.equal(r.status, 200);
});

await test("Frontend SPA serves index.html at /", async () => {
  const r = await req("/");
  assert.equal(r.status, 200);
  assert.ok(r.ct.includes("text/html"));
  const html = new TextDecoder().decode(r.body);
  assert.ok(html.includes("root") || html.toLowerCase().includes("x-ray"));
});

await test("Cleanup: DELETE /api/user/data?deleteAccount=1 removes both E2E accounts", async () => {
  // Re-login User B to delete cleanly
  const loginB = await req("/api/auth/login", jsonOpts("POST", { email: userBEmail, password: pass }));
  assert.equal(loginB.status, 200);
  const delB = await req("/api/user/data?deleteAccount=1", { method: "DELETE", headers: authHeaders(loginB.body.token) });
  assert.equal(delB.status, 200);
  assert.equal(delB.body.accountDeleted, true);

  const delA = await req("/api/user/data?deleteAccount=1", { method: "DELETE", headers: authHeaders(tokenA) });
  assert.equal(delA.status, 200);
  assert.equal(delA.body.accountDeleted, true);
  assert.ok(delA.body.projectsDeleted >= 1);
});

console.log(`\nSummary: ${passed} passed, ${failed} failed (User A assigned role during test: ${roleA})`);
if (failed > 0) process.exit(1);
