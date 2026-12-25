import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { analyzeApkFile } from "../dist/apk/apk-engine.js";
import { runAdvancedStaticAnalysisOnApk } from "../dist/static/static-engine.js";

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZip(entries) {
  const locals = [];
  const cds = [];
  let offset = 0;
  for (const e of entries) {
    const nb = Buffer.from(e.name, "utf8");
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, "utf8");
    const comp = deflateRawSync(raw);
    const crc = crc32(raw);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nb.length, 26);
    locals.push(lfh, nb, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nb.length, 28);
    cd.writeUInt32LE(offset, 42);
    cds.push(cd, nb);

    offset += lfh.length + nb.length + comp.length;
  }
  const cdBuf = Buffer.concat(cds);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

// Build a minimal, spec-compliant binary DEX v039 file with real classes, methods, fields & strings!
function buildTestDex() {
  const strings = [
    "V",
    "Z",
    "Ljava/lang/String;",
    "Ljava/lang/Object;",
    "Ljava/lang/Class;",
    "Lcom/xray/test/MainActivity;",
    "Lcom/xray/test/CryptoHelper;",
    "Ljavax/crypto/Cipher;",
    "Landroid/webkit/WebSettings;",
    "Landroid/webkit/WebView;",
    "Ldalvik/system/DexClassLoader;",
    "forName",
    "getInstance",
    "setJavaScriptEnabled",
    "addJavascriptInterface",
    "secretField",
    "AES/ECB/PKCS5Padding",
    "https://api.xray-lab.example/v1/auth",
    "http://insecure.xray-lab.example/ping",
    "AKIA9K7M2P4Q8R1S3T5U", // synthetic test pattern (entropy >= 3.0)
    "YOUR_API_KEY_PLACEHOLDER", // must NOT trigger false positive!
    "MainActivity.kt",
  ];
  const sIdx = (s) => strings.indexOf(s);

  const types = [
    "V",
    "Z",
    "Ljava/lang/String;",
    "Ljava/lang/Object;",
    "Ljava/lang/Class;",
    "Lcom/xray/test/MainActivity;",
    "Lcom/xray/test/CryptoHelper;",
    "Ljavax/crypto/Cipher;",
    "Landroid/webkit/WebSettings;",
    "Landroid/webkit/WebView;",
    "Ldalvik/system/DexClassLoader;",
  ];
  const tIdx = (t) => types.indexOf(t);

  // Header = 112 bytes
  const headerSize = 112;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const protoIdsOff = typeIdsOff + types.length * 4;
  const protos = [
    { ret: tIdx("V") },
    { ret: tIdx("Ljava/lang/Class;") },
  ];
  const fieldIdsOff = protoIdsOff + protos.length * 12;
  const fields = [{ cls: tIdx("Lcom/xray/test/CryptoHelper;"), type: tIdx("Ljava/lang/String;"), name: sIdx("secretField") }];
  const methodIdsOff = fieldIdsOff + fields.length * 8;
  const methods = [
    { cls: tIdx("Ljava/lang/Class;"), proto: 1, name: sIdx("forName") },
    { cls: tIdx("Ljavax/crypto/Cipher;"), proto: 0, name: sIdx("getInstance") },
    { cls: tIdx("Landroid/webkit/WebSettings;"), proto: 0, name: sIdx("setJavaScriptEnabled") },
    { cls: tIdx("Landroid/webkit/WebView;"), proto: 0, name: sIdx("addJavascriptInterface") },
  ];
  const classDefsOff = methodIdsOff + methods.length * 8;
  const classDefs = [
    { cls: tIdx("Lcom/xray/test/MainActivity;"), flags: 0x0001, sup: tIdx("Ljava/lang/Object;"), src: sIdx("MainActivity.kt") },
    { cls: tIdx("Lcom/xray/test/CryptoHelper;"), flags: 0x0011, sup: tIdx("Ljava/lang/Object;"), src: -1 },
  ];
  const dataOff = classDefsOff + classDefs.length * 32;

  const strDataParts = [];
  const strDataOffsets = [];
  let cur = dataOff;
  for (const s of strings) {
    strDataOffsets.push(cur);
    const b = Buffer.from(s, "utf8");
    const rec = Buffer.alloc(1 + b.length + 1);
    rec[0] = b.length;
    b.copy(rec, 1);
    rec[rec.length - 1] = 0;
    strDataParts.push(rec);
    cur += rec.length;
  }

  const totalSize = cur;
  const buf = Buffer.alloc(totalSize);
  Buffer.from("dex\n039\0", "ascii").copy(buf, 0);
  buf.writeUInt32LE(0x12345678, 8); // checksum
  buf.writeUInt32LE(totalSize, 32);
  buf.writeUInt32LE(headerSize, 36);
  buf.writeUInt32LE(0x12345678, 40); // endian

  buf.writeUInt32LE(strings.length, 56);
  buf.writeUInt32LE(stringIdsOff, 60);
  buf.writeUInt32LE(types.length, 64);
  buf.writeUInt32LE(typeIdsOff, 68);
  buf.writeUInt32LE(protos.length, 72);
  buf.writeUInt32LE(protoIdsOff, 76);
  buf.writeUInt32LE(fields.length, 80);
  buf.writeUInt32LE(fieldIdsOff, 84);
  buf.writeUInt32LE(methods.length, 88);
  buf.writeUInt32LE(methodIdsOff, 92);
  buf.writeUInt32LE(classDefs.length, 96);
  buf.writeUInt32LE(classDefsOff, 100);

  strDataOffsets.forEach((o, i) => buf.writeUInt32LE(o, stringIdsOff + i * 4));
  types.forEach((t, i) => buf.writeUInt32LE(sIdx(t), typeIdsOff + i * 4));
  protos.forEach((p, i) => {
    buf.writeUInt32LE(0, protoIdsOff + i * 12);
    buf.writeUInt32LE(p.ret, protoIdsOff + i * 12 + 4);
    buf.writeUInt32LE(0, protoIdsOff + i * 12 + 8);
  });
  fields.forEach((f, i) => {
    const o = fieldIdsOff + i * 8;
    buf.writeUInt16LE(f.cls, o);
    buf.writeUInt16LE(f.type, o + 2);
    buf.writeUInt32LE(f.name, o + 4);
  });
  methods.forEach((m, i) => {
    const o = methodIdsOff + i * 8;
    buf.writeUInt16LE(m.cls, o);
    buf.writeUInt16LE(m.proto, o + 2);
    buf.writeUInt32LE(m.name, o + 4);
  });
  classDefs.forEach((c, i) => {
    const o = classDefsOff + i * 32;
    buf.writeUInt32LE(c.cls, o);
    buf.writeUInt32LE(c.flags, o + 4);
    buf.writeUInt32LE(c.sup, o + 8);
    buf.writeUInt32LE(0, o + 12);
    buf.writeInt32LE(c.src, o + 16);
  });
  Buffer.concat(strDataParts).copy(buf, dataOff);
  return buf;
}

// Reuse minimal AXML builder with debuggable + SMS + INTERNET combo
function buildManifest() {
  const strings = [
    "android",
    "http://schemas.android.com/apk/res/android",
    "manifest",
    "package",
    "com.xray.test",
    "uses-permission",
    "name",
    "android.permission.READ_SMS",
    "android.permission.INTERNET",
    "application",
    "debuggable",
    "allowBackup",
  ];
  const idx = (s) => strings.indexOf(s);
  const parts = [];
  const offs = [];
  let rel = 0;
  for (const s of strings) {
    offs.push(rel);
    const b = Buffer.from(s, "utf8");
    const r = Buffer.alloc(3 + b.length);
    r[0] = b.length;
    r[1] = b.length;
    b.copy(r, 2);
    parts.push(r);
    rel += r.length;
  }
  const sd = Buffer.concat(parts);
  const pool = Buffer.alloc(28 + strings.length * 4 + sd.length);
  pool.writeUInt16LE(0x0001, 0);
  pool.writeUInt16LE(28, 2);
  pool.writeUInt32LE(pool.length, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(1 << 8, 16);
  pool.writeUInt32LE(28 + strings.length * 4, 20);
  offs.forEach((o, i) => pool.writeUInt32LE(o, 28 + i * 4));
  sd.copy(pool, 28 + strings.length * 4);

  const mkEl = (tag, attrs) => {
    const b = Buffer.alloc(36 + attrs.length * 20);
    b.writeUInt16LE(0x0102, 0);
    b.writeUInt16LE(16, 2);
    b.writeUInt32LE(b.length, 4);
    b.writeInt32LE(-1, 16);
    b.writeInt32LE(idx(tag), 20);
    b.writeUInt16LE(20, 24);
    b.writeUInt16LE(20, 26);
    b.writeUInt16LE(attrs.length, 28);
    attrs.forEach((a, i) => {
      const o = 36 + i * 20;
      b.writeInt32LE(a.ns ? idx("http://schemas.android.com/apk/res/android") : -1, o);
      b.writeInt32LE(idx(a.name), o + 4);
      if (a.bool !== undefined) {
        b.writeInt32LE(-1, o + 8);
        b[o + 15] = 0x12;
        b.writeUInt32LE(a.bool ? 0xffffffff : 0, o + 16);
      } else {
        b.writeInt32LE(idx(a.val), o + 8);
        b[o + 15] = 0x03;
        b.writeUInt32LE(idx(a.val), o + 16);
      }
    });
    return b;
  };
  const mkEnd = (tag) => {
    const b = Buffer.alloc(24);
    b.writeUInt16LE(0x0103, 0);
    b.writeUInt16LE(16, 2);
    b.writeUInt32LE(24, 4);
    b.writeInt32LE(-1, 16);
    b.writeInt32LE(idx(tag), 20);
    return b;
  };

  const body = Buffer.concat([
    pool,
    mkEl("manifest", [{ ns: false, name: "package", val: "com.xray.test" }]),
    mkEl("uses-permission", [{ ns: true, name: "name", val: "android.permission.READ_SMS" }]),
    mkEnd("uses-permission"),
    mkEl("uses-permission", [{ ns: true, name: "name", val: "android.permission.INTERNET" }]),
    mkEnd("uses-permission"),
    mkEl("application", [
      { ns: true, name: "debuggable", bool: true },
      { ns: true, name: "allowBackup", bool: true },
    ]),
    mkEnd("application"),
    mkEnd("manifest"),
  ]);
  const h = Buffer.alloc(8);
  h.writeUInt16LE(0x0003, 0);
  h.writeUInt16LE(8, 2);
  h.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([h, body]);
}

const dir = mkdtempSync(join(tmpdir(), "xray-static-test-"));
try {
  const apkPath = join(dir, "static-sample.apk");
  writeFileSync(
    apkPath,
    buildZip([
      { name: "AndroidManifest.xml", data: buildManifest() },
      { name: "classes.dex", data: buildTestDex() },
    ])
  );

  const apkMeta = await analyzeApkFile({ filePath: apkPath, originalName: "static-sample.apk" });
  const res = runAdvancedStaticAnalysisOnApk(apkPath, apkMeta);

  assert.equal(res.dexFiles.length, 1);
  assert.equal(res.dexFiles[0].version, "039");
  assert.equal(res.classesTotal, 2);
  assert.equal(res.methodsTotal, 4);
  assert.equal(res.fieldsTotal, 1);
  assert.ok(res.classes.some((c) => c.name === "com.xray.test.MainActivity" && c.isKotlinHint));
  assert.ok(res.hierarchy.some((h) => h.className === "com.xray.test.MainActivity" && h.superClass === "java.lang.Object"));
  assert.equal(res.reflectionIndicators.length, 1);
  assert.equal(res.cryptoUsage.length, 1);
  assert.equal(res.webviewIndicators.length, 2);
  assert.ok(res.cryptoWeakConstants.some((w) => w.value.includes("ECB")));
  assert.equal(res.urls.length, 2);
  assert.ok(res.uniqueDomains.includes("api.xray-lab.example"));
  assert.ok(res.urls.some((u) => u.isCleartext && u.domain === "insecure.xray-lab.example"));
  // Synthetic AWS-format key detected, placeholder ignored!
  assert.equal(res.credentialHits.length, 1);
  assert.equal(res.credentialHits[0].ruleId, "cred.aws-access-key");
  assert.equal(res.credentialHits[0].confidence, "heuristic");
  assert.ok(res.credentialHits[0].maskedValue.includes("••••"));
  // Permission combination detected
  assert.ok(res.permissionCombinations.some((c) => c.name.includes("SMS")));
  // Confirmed vs Heuristic separation verified!
  assert.ok(res.counts.confirmedFindings >= 2, "Expected confirmed debuggable & allowBackup findings");
  assert.ok(res.counts.heuristicFindings >= 4, "Expected heuristic reflection/webview/crypto/cred/perm findings");
  // Verify every finding carries all required fields
  for (const f of res.findings) {
    assert.ok(f.name && f.severity && f.technicalEvidence && f.location && f.explanation && f.potentialImpact && f.remediation);
  }

  console.log("PASS: Static Analysis Engine verified!");
  console.log(`  DEX=${res.dexFiles.length} (v${res.dexFiles[0].version}), Classes=${res.classesTotal}, Methods=${res.methodsTotal}, Fields=${res.fieldsTotal}`);
  console.log(`  Confirmed findings=${res.counts.confirmedFindings}, Heuristic findings=${res.counts.heuristicFindings}`);
  console.log(`  URLs=${res.urls.length}, Domains=${res.uniqueDomains.join(", ")}, CredHits=${res.credentialHits.length} (placeholder skipped!)`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
