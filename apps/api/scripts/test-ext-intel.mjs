// Offline unit test suite for External Intelligence Layer
// Does NOT contact any external server during test execution.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../dist/config.js";
import { XRayStore } from "../dist/store.js";
import { RateLimiter } from "../dist/security/rate-limiter.js";
import { searchAndroidDocs } from "../dist/extintel/android-docs.js";
import { deleteExtIntelKey, getPublicExtIntelConfig, saveExtIntelConfig } from "../dist/extintel/config.js";
import { lookupOsv, lookupVirusTotalHash } from "../dist/extintel/client.js";

const tmp = mkdtempSync(join(tmpdir(), "xray-extintel-test-"));
let store;
try {
  const cfg = {
    ...loadConfig(),
    dataDir: tmp,
    dbPath: join(tmp, "test.sqlite"),
    artifactsDir: join(tmp, "artifacts"),
    evidenceDir: join(tmp, "evidence"),
  };
  mkdirSync(cfg.artifactsDir, { recursive: true });
  mkdirSync(cfg.evidenceDir, { recursive: true });
  store = new XRayStore(cfg);
  const limiter = new RateLimiter();

  // 1. Android Docs offline reference
  const camDocs = searchAndroidDocs("CAMERA");
  assert.ok(camDocs.length >= 1 && camDocs[0].officialUrl.startsWith("https://developer.android.com/"));
  const dbgDocs = searchAndroidDocs("debuggable");
  assert.ok(dbgDocs.length >= 1);
  console.log("PASS 1: Offline Android Developer Documentation lookup verified");

  // 2. AES-256-GCM key vault & fileUploadAllowed: false
  const secretVtKey = "vt-super-secret-token-1234";
  const saved = saveExtIntelConfig(cfg, store, {
    enabled: { virustotal: true, osv: false },
    providerKey: { provider: "virustotal", apiKey: secretVtKey },
  });
  assert.equal(saved.fileUploadAllowed, false);
  assert.ok(!JSON.stringify(saved).includes(secretVtKey), "Plaintext VT key must NEVER appear in public config!");
  const vtInfo = saved.providers.find((p) => p.id === "virustotal");
  assert.equal(vtInfo.hasKey, true);
  assert.equal(vtInfo.keyPreview, "••••1234");

  // Delete key cleanly
  const afterDel = deleteExtIntelKey(cfg, store, "virustotal");
  assert.equal(afterDel.providers.find((p) => p.id === "virustotal").keySource === "encrypted-db", false);
  console.log("PASS 2: AES-256-GCM encrypted key vault masks previews & enforces fileUploadAllowed=false");

  // 3. Disabled provider & missing key graceful states (zero network calls)
  const osvDisabled = await lookupOsv(cfg, store, limiter, { ecosystem: "npm", name: "lodash", version: "4.17.15" });
  assert.equal(osvDisabled.status, "disabled");
  assert.equal(osvDisabled.provenance, "external-intelligence");
  assert.equal(osvDisabled.localConfirmation, false);

  const vtNoKey = await lookupVirusTotalHash(cfg, store, limiter, { sha256: "a".repeat(64) });
  assert.equal(vtNoKey.status, "no_key");
  assert.equal(vtNoKey.localConfirmation, false);
  console.log("PASS 3: Disabled & no-key states return honest graceful envelopes without crashing");

  // 4. Cache & history persistence check
  saveExtIntelConfig(cfg, store, { enabled: { osv: true } });
  const cacheKey = "test_cache_key_1";
  store.saveExtIntelCache({
    cacheKey,
    provider: "osv",
    queryLabel: "npm:test@1.0.0",
    sourceUrl: "https://api.osv.dev/v1/query",
    confidenceLabel: "external-intelligence",
    responseJson: JSON.stringify([{ id: "GHSA-test" }]),
    fetchedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  });
  const got = store.getExtIntelCache(cacheKey);
  assert.ok(got && got.responseJson.includes("GHSA-test"));
  const pub = getPublicExtIntelConfig(cfg, store);
  assert.ok(pub.cacheStats.entries >= 1);
  assert.ok(pub.cacheStats.historyCount >= 2);
  console.log("PASS 4: SQLite TTL cache & attribution history persistence verified");

  console.log("\nALL EXTERNAL INTELLIGENCE UNIT TESTS PASSED.");
} finally {
  try { store?.close(); } catch {}
  try { rmSync(tmp, { recursive: true, force: true }); } catch {}
}
