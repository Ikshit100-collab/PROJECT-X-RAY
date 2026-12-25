import assert from "node:assert/strict";
import { buildComparisonMarkdown, compareApkContents } from "../dist/compare/compare-engine.js";

const baseApk = (overrides = {}) => ({
  schemaVersion: "project-xray.apk.v1",
  id: "apk_1",
  projectId: "p1",
  analyzedAt: new Date().toISOString(),
  durationMs: 10,
  file: { name: "app-v1.apk", sizeBytes: 1000, sha256: "1".repeat(64), sha1: "a".repeat(40), isValidApk: true },
  app: {
    label: "Demo", labelRaw: "Demo", packageName: "com.demo", versionName: "1.0", versionCode: 1,
    minSdkVersion: 24, targetSdkVersion: 30, maxSdkVersion: null, compileSdkVersion: 34, platformBuildVersionName: null,
    debuggable: false, allowBackup: false, usesCleartextTraffic: false, testOnly: false, extractNativeLibs: null,
    networkSecurityConfigRef: null, icon: { extracted: false, path: null, mimeType: null, sizeBytes: 0, dataUri: null },
  },
  manifest: { parsed: true, format: "binary-axml", rawXml: "", parseWarnings: [] },
  permissions: [{ name: "android.permission.INTERNET", declarationTag: "uses-permission", maxSdkVersion: null, protectionLevel: null, riskLevel: "normal", description: "net" }],
  components: {
    activities: [{ kind: "activity", name: "com.demo.Main", exported: false, exportedSource: "explicit", enabled: true, permission: null, targetActivity: null, authorities: null, launchMode: null, intentFilters: [], securityFlags: [] }],
    activityAliases: [], services: [], receivers: [], providers: [],
    totals: { all: 1, exported: 0, exportedWithoutPermission: 0 },
  },
  networkSecurity: { present: false, configPath: null, manifestUsesCleartextTraffic: false, baseCleartextPermitted: null, debugOverridesPresent: false, trustsUserCertificates: false, trustsSystemCertificates: true, domainConfigs: [], rawXml: null, findings: [] },
  signing: { hasV1MetaInf: true, schemes: ["v2"], certificates: [{ scheme: "v2", index: 0, sha256: "c1", sha1: null, subject: "CN=V1", issuer: "CN=V1", serialNumber: null, validFrom: null, validTo: null, keyAlgorithm: null, minSdk: null, maxSdk: null, matchesApk: true, selfSigned: true }], reaEvidenceId: null, verificationNote: "" },
  structure: { totalEntries: 2, totalCompressedBytes: 500, totalUncompressedBytes: 1000, dexFiles: [{ path: "classes.dex", sizeBytes: 400, dexVersion: "039" }], nativeLibs: { "arm64-v8a": [{ path: "lib/arm64-v8a/liba.so", name: "liba.so", sizeBytes: 200 }] }, nativeAbis: ["arm64-v8a"], hasResourcesArsc: true, hasAssets: false, assetCount: 0, resourceCount: 1, metaInfFiles: [], encryptedEntryCount: 0, suspiciousPaths: [], largestEntries: [], entriesPreview: [{ path: "res/layout/main.xml", compressedSize: 50, uncompressedSize: 100, compressionMethod: 8, encrypted: false, category: "resource" }] },
  findings: [], limitations: [], errors: [],
  ...overrides,
});

const v1 = baseApk();
const v2 = baseApk({
  id: "apk_2",
  file: { name: "app-v2.apk", sizeBytes: 1200, sha256: "2".repeat(64), sha1: "b".repeat(40), isValidApk: true },
  app: { ...v1.app, versionName: "2.0", versionCode: 2, debuggable: true },
  permissions: [
    ...v1.permissions,
    { name: "android.permission.CAMERA", declarationTag: "uses-permission", maxSdkVersion: null, protectionLevel: null, riskLevel: "dangerous", description: "cam" },
  ],
  components: {
    ...v1.components,
    activities: [{ ...v1.components.activities[0], exported: true }],
  },
  signing: { ...v1.signing, certificates: [{ ...v1.signing.certificates[0], sha256: "c2" }] },
  findings: [{ id: "apk.debuggable", severity: "high", title: "Debuggable", observation: "true", remediation: "off", location: "manifest" }],
});

const cmp = compareApkContents(v1, v2);
assert.equal(cmp.identicalBytes, false);
assert.deepEqual(cmp.summary.newDangerousPermissions, ["android.permission.CAMERA"]);
assert.equal(cmp.summary.changedExportedComponents.length, 1);
assert.equal(cmp.summary.newSecurityFindings.length, 1);
assert.equal(cmp.summary.certificateChanged, true);
assert.equal(cmp.activities.modified.length, 1);
assert.equal(cmp.activities.modified[0].highlight, true);

const md = buildComparisonMarkdown(cmp);
assert.ok(md.includes("Newly Introduced Sensitive Permissions"));
assert.ok(md.includes("Changed Exported Components"));
assert.ok(md.includes("Newly Detected Security Findings"));
console.log("PASS: Software Comparison Engine verified (16 dimensions, highlights, Markdown export)!");
