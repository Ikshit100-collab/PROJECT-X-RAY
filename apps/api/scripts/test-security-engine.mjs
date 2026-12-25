import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runSecurityAssessment, SEVERITY_WEIGHTS, CONFIDENCE_MULTIPLIERS } from "../dist/security/security-engine.js";
import { XRayStore } from "../dist/store.js";

const dir = mkdtempSync(join(tmpdir(), "xray-sec-test-"));
let store;
try {
  store = new XRayStore({
    host: "127.0.0.1",
    port: 0,
    dataDir: dir,
    dbPath: join(dir, "test.sqlite"),
    artifactsDir: dir,
    evidenceDir: dir,
    webDistDir: dir,
    maxUploadBytes: 1024,
    reaCommand: { command: "node", args: [], source: "env", resolvedPath: null },
    copilot: { provider: "deterministic", geminiApiKey: null, geminiModel: "", openaiBaseUrl: "", openaiApiKey: null, openaiModel: "" },
  });

  // Insert one synthetic APK result with confirmed debuggable + allowBackup + cleartext + user CA + dangerous permission (info!)
  const proj = store.createProject({ name: "Security Demo APK", targetType: "apk", primarySha256: "a".repeat(64) });
  store.saveApkAnalysis({
    id: "apk_sec_1",
    projectId: proj.id,
    analyzedAt: new Date().toISOString(),
    file: { name: "demo.apk", sha256: "a".repeat(64), sha1: "b".repeat(40), sizeBytes: 1000 },
    app: {
      packageName: "com.demo.sec",
      label: "SecDemo",
      versionName: "1.0",
      targetSdkVersion: 29,
      debuggable: true,
      allowBackup: true,
      usesCleartextTraffic: true,
      testOnly: false,
    },
    permissions: [
      { name: "android.permission.CAMERA", riskLevel: "dangerous", description: "Camera" },
    ],
    components: {
      activities: [],
      activityAliases: [],
      services: [],
      receivers: [],
      providers: [],
      totals: { all: 0, exported: 0, exportedWithoutPermission: 0 },
    },
    networkSecurity: { trustsUserCertificates: true, baseCleartextPermitted: false, configPath: "res/xml/network_security_config.xml" },
    signing: { schemes: ["v2"] },
    structure: { suspiciousPaths: [] },
    findings: [],
  });

  const report = runSecurityAssessment(store, proj.id);
  // Confirmed: debuggable(15) + cleartext(8) + userCA(8) + allowBackup(3) + targetSdk<31(3) = 37
  // Informational: CAMERA permission = 0 pts!
  assert.equal(report.riskScore.score, 37);
  assert.equal(report.riskScore.band, "Moderate");
  assert.equal(report.counts.confirmed, 5);
  assert.equal(report.counts.informational, 1);
  assert.equal(report.counts.suspected, 0);
  assert.equal(SEVERITY_WEIGHTS.high * CONFIDENCE_MULTIPLIERS.confirmed, 15);
  assert.equal(SEVERITY_WEIGHTS.informational * CONFIDENCE_MULTIPLIERS.informational, 0);

  console.log("PASS: Security Assessment Engine verified!");
  console.log(`  score=${report.riskScore.score}/100 (${report.riskScore.band}), confirmed=${report.counts.confirmed}, informational=${report.counts.informational}, rules=${report.ruleCatalog.length}`);
} finally {
  try { store?.close(); } catch {}
  try { rmSync(dir, { recursive: true, force: true }); } catch {}
}
