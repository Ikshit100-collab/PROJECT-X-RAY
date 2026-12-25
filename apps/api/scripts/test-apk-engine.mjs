import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { analyzeApkFile } from "../dist/apk/apk-engine.js";
import { ApkValidationError } from "../dist/apk/zip-reader.js";

// --- Tiny deterministic ZIP builder (STORE & DEFLATE) ---
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, "utf8");
    const method = e.deflate ? 8 : 0;
    const comp = method === 8 ? deflateRawSync(raw) : raw;
    const crc = crc32(raw);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += lfh.length + nameBuf.length + comp.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

// --- Tiny valid Android Binary XML (AXML) encoder for testing ---
function buildAxml(spec) {
  const strings = [];
  const idxOf = (s) => {
    const i = strings.indexOf(s);
    if (i !== -1) return i;
    strings.push(s);
    return strings.length - 1;
  };
  const androidUri = "http://schemas.android.com/apk/res/android";
  idxOf("android");
  idxOf(androidUri);

  // Pre-collect all strings
  const collect = (node) => {
    idxOf(node.tag);
    for (const a of node.attrs || []) {
      idxOf(a.name);
      if (a.type === "string") idxOf(a.value);
    }
    for (const c of node.children || []) collect(c);
  };
  collect(spec);

  // Encode UTF-8 string pool
  const strChunks = [];
  const offsets = [];
  let rel = 0;
  for (const s of strings) {
    offsets.push(rel);
    const b = Buffer.from(s, "utf8");
    const rec = Buffer.alloc(2 + b.length + 1);
    rec[0] = s.length;
    rec[1] = b.length;
    b.copy(rec, 2);
    rec[rec.length - 1] = 0;
    strChunks.push(rec);
    rel += rec.length;
  }
  const strData = Buffer.concat(strChunks);
  const poolHeaderSize = 28;
  const stringsStart = poolHeaderSize + strings.length * 4;
  const poolChunkSize = stringsStart + strData.length;
  const poolBuf = Buffer.alloc(poolChunkSize);
  poolBuf.writeUInt16LE(0x0001, 0);
  poolBuf.writeUInt16LE(poolHeaderSize, 2);
  poolBuf.writeUInt32LE(poolChunkSize, 4);
  poolBuf.writeUInt32LE(strings.length, 8);
  poolBuf.writeUInt32LE(0, 12);
  poolBuf.writeUInt32LE(1 << 8, 16); // UTF-8
  poolBuf.writeUInt32LE(stringsStart, 20);
  poolBuf.writeUInt32LE(0, 24);
  offsets.forEach((o, i) => poolBuf.writeUInt32LE(o, poolHeaderSize + i * 4));
  strData.copy(poolBuf, stringsStart);

  const chunks = [poolBuf];
  // START_NAMESPACE
  const startNs = Buffer.alloc(24);
  startNs.writeUInt16LE(0x0100, 0);
  startNs.writeUInt16LE(16, 2);
  startNs.writeUInt32LE(24, 4);
  startNs.writeInt32LE(idxOf("android"), 16);
  startNs.writeInt32LE(idxOf(androidUri), 20);
  chunks.push(startNs);

  const emitNode = (node) => {
    const attrs = node.attrs || [];
    const elBuf = Buffer.alloc(36 + attrs.length * 20);
    elBuf.writeUInt16LE(0x0102, 0);
    elBuf.writeUInt16LE(16, 2);
    elBuf.writeUInt32LE(elBuf.length, 4);
    elBuf.writeInt32LE(-1, 16);
    elBuf.writeInt32LE(idxOf(node.tag), 20);
    elBuf.writeUInt16LE(20, 24); // attrStart
    elBuf.writeUInt16LE(20, 26); // attrSize
    elBuf.writeUInt16LE(attrs.length, 28);
    attrs.forEach((a, i) => {
      const o = 36 + i * 20;
      elBuf.writeInt32LE(a.ns === "android" ? idxOf(androidUri) : -1, o);
      elBuf.writeInt32LE(idxOf(a.name), o + 4);
      if (a.type === "string") {
        elBuf.writeInt32LE(idxOf(a.value), o + 8);
        elBuf.writeUInt16LE(8, o + 12);
        elBuf[o + 15] = 0x03;
        elBuf.writeUInt32LE(idxOf(a.value), o + 16);
      } else if (a.type === "int") {
        elBuf.writeInt32LE(-1, o + 8);
        elBuf.writeUInt16LE(8, o + 12);
        elBuf[o + 15] = 0x10;
        elBuf.writeInt32LE(a.value, o + 16);
      } else if (a.type === "bool") {
        elBuf.writeInt32LE(-1, o + 8);
        elBuf.writeUInt16LE(8, o + 12);
        elBuf[o + 15] = 0x12;
        elBuf.writeUInt32LE(a.value ? 0xffffffff : 0, o + 16);
      }
    });
    chunks.push(elBuf);
    for (const c of node.children || []) emitNode(c);
    const endEl = Buffer.alloc(24);
    endEl.writeUInt16LE(0x0103, 0);
    endEl.writeUInt16LE(16, 2);
    endEl.writeUInt32LE(24, 4);
    endEl.writeInt32LE(-1, 16);
    endEl.writeInt32LE(idxOf(node.tag), 20);
    chunks.push(endEl);
  };
  emitNode(spec);

  const body = Buffer.concat(chunks);
  const header = Buffer.alloc(8);
  header.writeUInt16LE(0x0003, 0);
  header.writeUInt16LE(8, 2);
  header.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([header, body]);
}

// 1x1 valid PNG pixel
const SAMPLE_PNG = Buffer.from(
  "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c63f8cf800f00048501809e9363740000000049454e44ae426082",
  "hex"
);

const dir = mkdtempSync(join(tmpdir(), "xray-apk-test-"));
try {
  // TEST 1: Valid realistic synthetic APK
  const manifestBuf = buildAxml({
    tag: "manifest",
    attrs: [
      { name: "package", type: "string", value: "com.example.xraydemo" },
      { ns: "android", name: "versionCode", type: "int", value: 42 },
      { ns: "android", name: "versionName", type: "string", value: "2.4.0" },
      { ns: "android", name: "compileSdkVersion", type: "int", value: 34 },
    ],
    children: [
      {
        tag: "uses-sdk",
        attrs: [
          { ns: "android", name: "minSdkVersion", type: "int", value: 24 },
          { ns: "android", name: "targetSdkVersion", type: "int", value: 30 },
        ],
      },
      { tag: "uses-permission", attrs: [{ ns: "android", name: "name", type: "string", value: "android.permission.INTERNET" }] },
      { tag: "uses-permission", attrs: [{ ns: "android", name: "name", type: "string", value: "android.permission.CAMERA" }] },
      { tag: "uses-permission", attrs: [{ ns: "android", name: "name", type: "string", value: "android.permission.READ_SMS" }] },
      {
        tag: "application",
        attrs: [
          { ns: "android", name: "label", type: "string", value: "X-Ray Demo App" },
          { ns: "android", name: "icon", type: "string", value: "res/mipmap-xxxhdpi/ic_launcher.png" },
          { ns: "android", name: "debuggable", type: "bool", value: true },
          { ns: "android", name: "allowBackup", type: "bool", value: true },
          { ns: "android", name: "usesCleartextTraffic", type: "bool", value: true },
          { ns: "android", name: "networkSecurityConfig", type: "string", value: "res/xml/network_security_config.xml" },
        ],
        children: [
          {
            tag: "activity",
            attrs: [
              { ns: "android", name: "name", type: "string", value: ".MainActivity" },
              { ns: "android", name: "exported", type: "bool", value: true },
            ],
            children: [
              {
                tag: "intent-filter",
                children: [
                  { tag: "action", attrs: [{ ns: "android", name: "name", type: "string", value: "android.intent.action.MAIN" }] },
                  { tag: "category", attrs: [{ ns: "android", name: "name", type: "string", value: "android.intent.category.LAUNCHER" }] },
                ],
              },
            ],
          },
          {
            tag: "service",
            attrs: [
              { ns: "android", name: "name", type: "string", value: ".SyncService" },
              { ns: "android", name: "exported", type: "bool", value: true },
            ],
          },
          {
            tag: "receiver",
            attrs: [{ ns: "android", name: "name", type: "string", value: ".BootReceiver" }],
            children: [
              {
                tag: "intent-filter",
                children: [
                  { tag: "action", attrs: [{ ns: "android", name: "name", type: "string", value: "android.intent.action.BOOT_COMPLETED" }] },
                ],
              },
            ],
          },
          {
            tag: "provider",
            attrs: [
              { ns: "android", name: "name", type: "string", value: ".DataProvider" },
              { ns: "android", name: "authorities", type: "string", value: "com.example.xraydemo.provider" },
              { ns: "android", name: "exported", type: "bool", value: true },
            ],
          },
        ],
      },
    ],
  });

  const nscXml = `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>`;

  const validApkPath = join(dir, "valid-demo.apk");
  writeFileSync(
    validApkPath,
    buildZip([
      { name: "AndroidManifest.xml", data: manifestBuf, deflate: true },
      { name: "res/mipmap-xxxhdpi/ic_launcher.png", data: SAMPLE_PNG },
      { name: "res/xml/network_security_config.xml", data: nscXml, deflate: true },
      { name: "classes.dex", data: Buffer.from("dex\n039\0dummy-dex-bytes"), deflate: true },
      { name: "lib/arm64-v8a/libnative.so", data: Buffer.from("\x7fELFdummy"), deflate: true },
      { name: "assets/config.json", data: '{"env":"lab"}' },
      { name: "META-INF/MANIFEST.MF", data: "Manifest-Version: 1.0\r\n" },
    ])
  );

  const validRes = await analyzeApkFile({ filePath: validApkPath, originalName: "valid-demo.apk" });
  assert.equal(validRes.file.isValidApk, true);
  assert.equal(validRes.app.packageName, "com.example.xraydemo");
  assert.equal(validRes.app.label, "X-Ray Demo App");
  assert.equal(validRes.app.versionName, "2.4.0");
  assert.equal(validRes.app.versionCode, 42);
  assert.equal(validRes.app.minSdkVersion, 24);
  assert.equal(validRes.app.targetSdkVersion, 30);
  assert.equal(validRes.app.debuggable, true);
  assert.equal(validRes.app.icon.extracted, true);
  assert.equal(validRes.app.icon.mimeType, "image/png");
  assert.equal(validRes.permissions.length, 3);
  assert.equal(validRes.components.totals.all, 4);
  assert.equal(validRes.components.totals.exported, 4);
  assert.equal(validRes.components.totals.exportedWithoutPermission, 3);
  assert.equal(validRes.networkSecurity.present, true);
  assert.equal(validRes.networkSecurity.trustsUserCertificates, true);
  assert.equal(validRes.structure.dexFiles[0].dexVersion, "039");
  assert.deepEqual(validRes.structure.nativeAbis, ["arm64-v8a"]);
  assert.ok(validRes.file.sha256.length === 64);
  assert.ok(validRes.file.sha1.length === 40);
  assert.ok(validRes.findings.some((f) => f.id === "apk.debuggable"));
  assert.ok(validRes.findings.some((f) => f.id === "apk.trusts-user-ca"));
  console.log("PASS 1: Valid APK (AXML, icon, SDK, perms, components, NSC, DEX, native ABI, hashes, findings)");

  // TEST 2: Invalid non-ZIP file
  const fakeApk = join(dir, "fake.apk");
  writeFileSync(fakeApk, "this is not a zip file at all");
  await assert.rejects(
    () => analyzeApkFile({ filePath: fakeApk, originalName: "fake.apk" }),
    (err) => err instanceof ApkValidationError && err.code === "NOT_A_ZIP"
  );
  console.log("PASS 2: Non-ZIP rejected cleanly (NOT_A_ZIP)");

  // TEST 3: Valid ZIP missing AndroidManifest.xml
  const noManifest = join(dir, "nomanifest.apk");
  writeFileSync(noManifest, buildZip([{ name: "hello.txt", data: "hi" }]));
  await assert.rejects(
    () => analyzeApkFile({ filePath: noManifest, originalName: "nomanifest.apk" }),
    (err) => err instanceof ApkValidationError && err.code === "MISSING_MANIFEST"
  );
  console.log("PASS 3: ZIP missing AndroidManifest.xml rejected cleanly (MISSING_MANIFEST)");

  // TEST 4: Empty file
  const emptyApk = join(dir, "empty.apk");
  writeFileSync(emptyApk, Buffer.alloc(0));
  await assert.rejects(
    () => analyzeApkFile({ filePath: emptyApk, originalName: "empty.apk" }),
    (err) => err instanceof ApkValidationError && err.code === "FILE_EMPTY"
  );
  console.log("PASS 4: Empty file rejected cleanly (FILE_EMPTY)");

  // TEST 5: Zip-Slip traversal + corrupted AXML handled safely
  const hostileApk = join(dir, "hostile.apk");
  writeFileSync(
    hostileApk,
    buildZip([
      { name: "AndroidManifest.xml", data: Buffer.from([0x03, 0x00, 0x08, 0x00, 0xff, 0xff, 0xff, 0xff, 0x99]) },
      { name: "../../evil.sh", data: "echo pwned" },
    ])
  );
  const hostileRes = await analyzeApkFile({ filePath: hostileApk, originalName: "hostile.apk" });
  assert.ok(hostileRes.structure.suspiciousPaths.includes("../../evil.sh"));
  assert.ok(hostileRes.findings.some((f) => f.id === "apk.zip-slip-paths"));
  assert.ok(hostileRes.manifest.parseWarnings.length > 0);
  console.log("PASS 5: Zip-Slip path & truncated AXML safely detected without crashing or extracting");

  console.log("\nALL 5 APK ENGINE TESTS PASSED.");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
