// Unit test suite for X-RAY LAB (controlled dynamic-analysis integration interface)
// Verifies honest unavailable readiness, refusal to execute on app server, and static-vs-dynamic correlation.
import assert from "node:assert/strict";
import { probeLabInfrastructure } from "../dist/lab/readiness.js";
import { SandboxUnavailableError, UnavailableLocalAdapter } from "../dist/lab/runner-adapter.js";
import { correlateStaticAndDynamic } from "../dist/lab/correlation.js";

// 1. Live readiness probe reports hostExecutionAllowed: false and honest status
delete process.env.XRAY_LAB_RUNNER_URL;
const status = await probeLabInfrastructure();
assert.equal(status.hostExecutionAllowed, false, "Host execution must NEVER be allowed");
assert.equal(status.mode, "unavailable");
assert.equal(status.readyForDynamicExecution, false);
assert.ok(status.missingRequirements.length >= 3, "Must honestly list missing emulator infrastructure");
console.log(`PASS 1: Honest infrastructure probe (mode=${status.mode}, missing=${status.missingRequirements.length})`);

// 2. UnavailableLocalAdapter strictly refuses execution (never fakes dynamic runs)
const adapter = new UnavailableLocalAdapter();
await assert.rejects(
  () => adapter.startSession({ id: "lab_test" }),
  (err) => err instanceof SandboxUnavailableError && err.message.includes("refuses to execute")
);
const destroy = await adapter.destroySession({ id: "lab_test" });
assert.equal(destroy.destroyed, true);
assert.ok(destroy.receipt.includes("local-noop-"));
console.log("PASS 2: UnavailableLocalAdapter refuses app-server execution with SandboxUnavailableError");

// 3. Static vs Dynamic correlation engine accuracy
const fakeApk = {
  permissions: [
    { name: "android.permission.CAMERA" },
    { name: "android.permission.INTERNET" },
  ],
  findings: [{ id: "f1" }],
};
const fakeSta = {
  uniqueDomains: ["api.known.example", "cdn.static-only.example"],
  findings: [{ id: "s1" }],
};
const fakeObs = {
  provenance: "imported-external-emulator",
  emulatorInfo: { platform: "android-avd", androidVersion: "14", apiLevel: 34, imageLabel: null, networkMode: "sinkhole-dns", disposableId: "avd-1" },
  collectedAt: new Date().toISOString(),
  startup: [{ timestamp: "2026-12-26T00:00:01Z", component: "MainActivity", event: "displayed", launchTimeMs: 500, coldStart: true }],
  permissions: [
    { timestamp: "2026-12-26T00:00:02Z", permission: "android.permission.CAMERA", caller: "app", outcome: "requested" },
    { timestamp: "2026-12-26T00:00:03Z", permission: "android.permission.READ_CONTACTS", caller: "app", outcome: "denied" },
  ],
  processes: [],
  fileActivity: [],
  network: [{ timestamp: "2026-12-26T00:00:04Z", protocol: "https", destinationIp: "192.0.2.1", destinationPort: 443, hostname: "api.known.example", direction: "outbound", bytesSent: 100, bytesReceived: 0, blockedByPolicy: true }],
  dns: [
    { timestamp: "2026-12-26T00:00:04Z", query: "api.known.example", recordType: "A", responseCode: "NOERROR", resolvedIps: ["192.0.2.1"], sinkholed: true },
    { timestamp: "2026-12-26T00:00:05Z", query: "unexpected.runtime.example", recordType: "A", responseCode: "NXDOMAIN", resolvedIps: [], sinkholed: true },
  ],
  crashes: [],
  runtimeErrors: [],
  timeline: [],
  limitations: [],
};

const corr = correlateStaticAndDynamic(fakeApk, fakeSta, fakeObs);
assert.deepEqual(corr.permissions.declaredAndObserved, ["android.permission.CAMERA"]);
assert.deepEqual(corr.permissions.declaredOnly, ["android.permission.INTERNET"]);
assert.deepEqual(corr.permissions.observedWithoutDeclaration, ["android.permission.READ_CONTACTS"]);
assert.deepEqual(corr.networkDomains.staticAndObserved, ["api.known.example"]);
assert.deepEqual(corr.networkDomains.staticOnly, ["cdn.static-only.example"]);
assert.deepEqual(corr.networkDomains.observedOnlyRuntime, ["unexpected.runtime.example"]);
assert.equal(corr.summary.staticFindingsCount, 2);
console.log("PASS 3: Static-vs-Dynamic correlation accurately classifies permissions & runtime domains");

console.log("\nALL X-RAY LAB UNIT TESTS PASSED.");
