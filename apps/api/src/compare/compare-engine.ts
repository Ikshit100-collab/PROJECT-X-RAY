import { randomUUID } from "node:crypto";
import type { ApkAnalysisResult, ApkComponentInfo } from "../apk/types.js";
import type { BinaryAnalysisResult } from "../binary/types.js";
import type { StaticAnalysisResult } from "../static/types.js";

export interface DiffList<T = string> {
  added: T[];
  removed: T[];
  modified: Array<{ key: string; before: string; after: string; highlight?: boolean }>;
  unchangedCount: number;
}

export interface FieldChange {
  field: string;
  before: string;
  after: string;
  status: "unchanged" | "modified";
  highlight?: boolean;
}

export interface SoftwareComparisonResult {
  schemaVersion: "project-xray.compare.v1";
  id: string;
  kind: "apk" | "binary";
  createdAt: string;
  left: { name: string; sizeBytes: number; sha256: string; sha1: string };
  right: { name: string; sizeBytes: number; sha256: string; sha1: string };
  identicalBytes: boolean;
  summary: {
    addedTotal: number;
    removedTotal: number;
    modifiedTotal: number;
    unchangedTotal: number;
    newDangerousPermissions: string[];
    changedExportedComponents: string[];
    newSecurityFindings: string[];
    certificateChanged: boolean;
  };
  metadata: FieldChange[];
  manifestConfig: FieldChange[];
  permissions: DiffList<string>;
  activities: DiffList<string>;
  services: DiffList<string>;
  receivers: DiffList<string>;
  providers: DiffList<string>;
  nativeLibraries: DiffList<string>;
  dexFiles: DiffList<string>;
  strings: DiffList<string>;
  resources: DiffList<string>;
  certificates: DiffList<string>;
  findings: DiffList<string>;
  // Binary-specific extra sections
  sections?: DiffList<string>;
  symbols?: DiffList<string>;
  dependencies?: DiffList<string>;
  exports?: DiffList<string>;
  note: string;
}

function diffStringSets(a: string[], b: string[], maxItems = 150): DiffList<string> {
  const setA = new Set(a);
  const setB = new Set(b);
  const added = [...setB].filter((x) => !setA.has(x)).sort();
  const removed = [...setA].filter((x) => !setB.has(x)).sort();
  const unchangedCount = [...setA].filter((x) => setB.has(x)).length;
  return {
    added: added.slice(0, maxItems),
    removed: removed.slice(0, maxItems),
    modified: [],
    unchangedCount,
  };
}

function diffKeyedSize(
  left: Array<{ key: string; detail: string }>,
  right: Array<{ key: string; detail: string }>
): DiffList<string> {
  const mapA = new Map(left.map((x) => [x.key, x.detail]));
  const mapB = new Map(right.map((x) => [x.key, x.detail]));
  const added: string[] = [];
  const removed: string[] = [];
  const modified: DiffList<string>["modified"] = [];
  let unchangedCount = 0;

  for (const [k, vB] of mapB.entries()) {
    if (!mapA.has(k)) added.push(k);
    else if (mapA.get(k) !== vB) modified.push({ key: k, before: mapA.get(k)!, after: vB });
    else unchangedCount++;
  }
  for (const k of mapA.keys()) {
    if (!mapB.has(k)) removed.push(k);
  }
  return {
    added: added.slice(0, 150),
    removed: removed.slice(0, 150),
    modified: modified.slice(0, 150),
    unchangedCount,
  };
}

function diffComponents(
  left: ApkComponentInfo[],
  right: ApkComponentInfo[]
): { diff: DiffList<string>; changedExported: string[] } {
  const mapA = new Map(left.map((c) => [c.name, c]));
  const mapB = new Map(right.map((c) => [c.name, c]));
  const added: string[] = [];
  const removed: string[] = [];
  const modified: DiffList<string>["modified"] = [];
  const changedExported: string[] = [];
  let unchangedCount = 0;

  const sig = (c: ApkComponentInfo) =>
    `exported=${String(c.exported)}, perm=${c.permission ?? "none"}, auth=${c.authorities ?? "none"}`;

  for (const [name, cB] of mapB.entries()) {
    const cA = mapA.get(name);
    if (!cA) {
      added.push(name);
      if (cB.exported) changedExported.push(`+ ${cB.kind} ${name} (exported=true)`);
    } else if (sig(cA) !== sig(cB)) {
      const expChanged = cA.exported !== cB.exported;
      modified.push({
        key: name,
        before: sig(cA),
        after: sig(cB),
        highlight: expChanged,
      });
      if (expChanged) {
        changedExported.push(`~ ${cB.kind} ${name} (${String(cA.exported)} → ${String(cB.exported)})`);
      }
    } else {
      unchangedCount++;
    }
  }
  for (const [name, cA] of mapA.entries()) {
    if (!mapB.has(name)) {
      removed.push(name);
      if (cA.exported) changedExported.push(`- ${cA.kind} ${name} (was exported)`);
    }
  }

  return {
    diff: { added, removed, modified, unchangedCount },
    changedExported,
  };
}

function makeField(field: string, before: unknown, after: unknown, highlightOnChange = false): FieldChange {
  const b = before === null || before === undefined ? "—" : String(before);
  const a = after === null || after === undefined ? "—" : String(after);
  const changed = b !== a;
  return {
    field,
    before: b,
    after: a,
    status: changed ? "modified" : "unchanged",
    highlight: changed && highlightOnChange,
  };
}

export function compareApkContents(
  leftApk: ApkAnalysisResult,
  rightApk: ApkAnalysisResult,
  leftStatic?: StaticAnalysisResult | null,
  rightStatic?: StaticAnalysisResult | null
): SoftwareComparisonResult {
  const metadata: FieldChange[] = [
    makeField("Application Label", leftApk.app.label, rightApk.app.label),
    makeField("Package Identifier", leftApk.app.packageName, rightApk.app.packageName, true),
    makeField("Version Name", leftApk.app.versionName, rightApk.app.versionName),
    makeField("Version Code", leftApk.app.versionCode, rightApk.app.versionCode),
    makeField("minSdkVersion", leftApk.app.minSdkVersion, rightApk.app.minSdkVersion),
    makeField("targetSdkVersion", leftApk.app.targetSdkVersion, rightApk.app.targetSdkVersion, true),
    makeField("compileSdkVersion", leftApk.app.compileSdkVersion, rightApk.app.compileSdkVersion),
    makeField("SHA-256", leftApk.file.sha256, rightApk.file.sha256),
    makeField("SHA-1", leftApk.file.sha1, rightApk.file.sha1),
    makeField("File Size (bytes)", leftApk.file.sizeBytes, rightApk.file.sizeBytes),
  ];

  const manifestConfig: FieldChange[] = [
    makeField("android:debuggable", leftApk.app.debuggable, rightApk.app.debuggable, true),
    makeField("android:allowBackup", leftApk.app.allowBackup, rightApk.app.allowBackup, true),
    makeField("android:usesCleartextTraffic", leftApk.app.usesCleartextTraffic, rightApk.app.usesCleartextTraffic, true),
    makeField("android:testOnly", leftApk.app.testOnly, rightApk.app.testOnly),
    makeField("android:extractNativeLibs", leftApk.app.extractNativeLibs, rightApk.app.extractNativeLibs),
    makeField("Network Security Config Present", leftApk.networkSecurity.present, rightApk.networkSecurity.present),
    makeField("Base Cleartext Permitted", leftApk.networkSecurity.baseCleartextPermitted, rightApk.networkSecurity.baseCleartextPermitted, true),
    makeField("Trusts User CAs", leftApk.networkSecurity.trustsUserCertificates, rightApk.networkSecurity.trustsUserCertificates, true),
    makeField("Debug Overrides Present", leftApk.networkSecurity.debugOverridesPresent, rightApk.networkSecurity.debugOverridesPresent),
  ];

  const permissions = diffStringSets(
    leftApk.permissions.map((p) => p.name),
    rightApk.permissions.map((p) => p.name)
  );
  const rightDangerous = new Set(
    rightApk.permissions.filter((p) => p.riskLevel === "dangerous").map((p) => p.name)
  );
  const newDangerousPermissions = permissions.added.filter((p) => rightDangerous.has(p));

  const acts = diffComponents(leftApk.components.activities, rightApk.components.activities);
  const svcs = diffComponents(leftApk.components.services, rightApk.components.services);
  const rcvs = diffComponents(leftApk.components.receivers, rightApk.components.receivers);
  const provs = diffComponents(leftApk.components.providers, rightApk.components.providers);

  const flattenLibs = (a: ApkAnalysisResult) => {
    const out: Array<{ key: string; detail: string }> = [];
    for (const [abi, libs] of Object.entries(a.structure.nativeLibs)) {
      for (const lib of libs) out.push({ key: `${abi}/${lib.name}`, detail: `${lib.sizeBytes}B` });
    }
    return out;
  };
  const nativeLibraries = diffKeyedSize(flattenLibs(leftApk), flattenLibs(rightApk));

  const dexFiles = diffKeyedSize(
    leftApk.structure.dexFiles.map((d) => ({ key: d.path, detail: `v${d.dexVersion ?? "?"} (${d.sizeBytes}B)` })),
    rightApk.structure.dexFiles.map((d) => ({ key: d.path, detail: `v${d.dexVersion ?? "?"} (${d.sizeBytes}B)` }))
  );

  const extractStrings = (a: ApkAnalysisResult, s?: StaticAnalysisResult | null) => {
    const out: string[] = [];
    if (s) {
      out.push(...s.urls.map((u) => u.url));
      out.push(...s.packages.map((p) => p.name));
      out.push(...s.classes.slice(0, 120).map((c) => c.name));
    }
    out.push(...a.permissions.map((p) => p.name));
    return out;
  };
  const strings = diffStringSets(extractStrings(leftApk, leftStatic), extractStrings(rightApk, rightStatic));

  const resEntries = (a: ApkAnalysisResult) =>
    a.structure.entriesPreview
      .filter((e) => e.category === "resource" || e.category === "asset")
      .map((e) => ({ key: e.path, detail: `${e.uncompressedSize}B` }));
  const resources = diffKeyedSize(resEntries(leftApk), resEntries(rightApk));

  const certList = (a: ApkAnalysisResult) =>
    a.signing.certificates.map(
      (c) => `${c.scheme}:${c.sha256 ?? c.subject ?? "unknown"}`
    );
  const certificates = diffStringSets(certList(leftApk), certList(rightApk));

  const findings = diffStringSets(
    leftApk.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.title}`),
    rightApk.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.title}`)
  );

  const buckets = [permissions, acts.diff, svcs.diff, rcvs.diff, provs.diff, nativeLibraries, dexFiles, strings, resources, certificates, findings];
  const addedTotal = buckets.reduce((s, b) => s + b.added.length, 0);
  const removedTotal = buckets.reduce((s, b) => s + b.removed.length, 0);
  const modifiedTotal =
    buckets.reduce((s, b) => s + b.modified.length, 0) +
    metadata.filter((m) => m.status === "modified").length +
    manifestConfig.filter((m) => m.status === "modified").length;
  const unchangedTotal =
    buckets.reduce((s, b) => s + b.unchangedCount, 0) +
    metadata.filter((m) => m.status === "unchanged").length +
    manifestConfig.filter((m) => m.status === "unchanged").length;

  return {
    schemaVersion: "project-xray.compare.v1",
    id: `cmp_${randomUUID().replace(/-/g, "")}`,
    kind: "apk",
    createdAt: new Date().toISOString(),
    left: { name: leftApk.file.name, sizeBytes: leftApk.file.sizeBytes, sha256: leftApk.file.sha256, sha1: leftApk.file.sha1 },
    right: { name: rightApk.file.name, sizeBytes: rightApk.file.sizeBytes, sha256: rightApk.file.sha256, sha1: rightApk.file.sha1 },
    identicalBytes: leftApk.file.sha256 === rightApk.file.sha256,
    summary: {
      addedTotal,
      removedTotal,
      modifiedTotal,
      unchangedTotal,
      newDangerousPermissions,
      changedExportedComponents: [
        ...acts.changedExported,
        ...svcs.changedExported,
        ...rcvs.changedExported,
        ...provs.changedExported,
      ],
      newSecurityFindings: findings.added,
      certificateChanged: certificates.added.length > 0 || certificates.removed.length > 0,
    },
    metadata,
    manifestConfig,
    permissions,
    activities: acts.diff,
    services: svcs.diff,
    receivers: rcvs.diff,
    providers: provs.diff,
    nativeLibraries,
    dexFiles,
    strings,
    resources,
    certificates,
    findings,
    note: "Comparison computed directly from actual parsed APK contents, hashes, manifests, DEX metadata, and archives — never from filenames or version strings alone.",
  };
}

export function compareBinaryContents(
  leftBin: BinaryAnalysisResult,
  rightBin: BinaryAnalysisResult
): SoftwareComparisonResult {
  const emptyDiff: DiffList<string> = { added: [], removed: [], modified: [], unchangedCount: 0 };
  const metadata: FieldChange[] = [
    makeField("Format", leftBin.format.toUpperCase(), rightBin.format.toUpperCase(), true),
    makeField("Architecture", leftBin.architecture, rightBin.architecture, true),
    makeField("Bits", leftBin.bits, rightBin.bits),
    makeField("Endianness", leftBin.endianness, rightBin.endianness),
    makeField("Entry Point", leftBin.entryPoint, rightBin.entryPoint),
    makeField("File Type", leftBin.fileType, rightBin.fileType),
    makeField("Overall Entropy", leftBin.entropy.overall, rightBin.entropy.overall),
    makeField("SHA-256", leftBin.file.sha256, rightBin.file.sha256),
    makeField("SHA-1", leftBin.file.sha1, rightBin.file.sha1),
    makeField("File Size (bytes)", leftBin.file.sizeBytes, rightBin.file.sizeBytes),
  ];

  const sections = diffKeyedSize(
    leftBin.sections.map((s) => ({ key: s.name, detail: `${s.size}B (ent=${s.entropy ?? "?"})` })),
    rightBin.sections.map((s) => ({ key: s.name, detail: `${s.size}B (ent=${s.entropy ?? "?"})` }))
  );
  const symbols = diffStringSets(leftBin.symbols.map((s) => s.name), rightBin.symbols.map((s) => s.name));
  const dependencies = diffStringSets(leftBin.dependencies, rightBin.dependencies);
  const exportsDiff = diffStringSets(leftBin.exports, rightBin.exports);
  const strings = diffStringSets(leftBin.strings.map((s) => s.value), rightBin.strings.map((s) => s.value));

  const buckets = [sections, symbols, dependencies, exportsDiff, strings];
  return {
    schemaVersion: "project-xray.compare.v1",
    id: `cmp_${randomUUID().replace(/-/g, "")}`,
    kind: "binary",
    createdAt: new Date().toISOString(),
    left: { name: leftBin.file.name, sizeBytes: leftBin.file.sizeBytes, sha256: leftBin.file.sha256, sha1: leftBin.file.sha1 },
    right: { name: rightBin.file.name, sizeBytes: rightBin.file.sizeBytes, sha256: rightBin.file.sha256, sha1: rightBin.file.sha1 },
    identicalBytes: leftBin.file.sha256 === rightBin.file.sha256,
    summary: {
      addedTotal: buckets.reduce((s, b) => s + b.added.length, 0),
      removedTotal: buckets.reduce((s, b) => s + b.removed.length, 0),
      modifiedTotal:
        buckets.reduce((s, b) => s + b.modified.length, 0) +
        metadata.filter((m) => m.status === "modified").length,
      unchangedTotal:
        buckets.reduce((s, b) => s + b.unchangedCount, 0) +
        metadata.filter((m) => m.status === "unchanged").length,
      newDangerousPermissions: [],
      changedExportedComponents: [],
      newSecurityFindings: [],
      certificateChanged: false,
    },
    metadata,
    manifestConfig: [],
    permissions: emptyDiff,
    activities: emptyDiff,
    services: emptyDiff,
    receivers: emptyDiff,
    providers: emptyDiff,
    nativeLibraries: dependencies,
    dexFiles: emptyDiff,
    strings,
    resources: emptyDiff,
    certificates: emptyDiff,
    findings: emptyDiff,
    sections,
    symbols,
    dependencies,
    exports: exportsDiff,
    note: "Comparison computed directly from actual parsed binary headers, sections, symbols, imports/exports, strings, and SHA-256 digests.",
  };
}

export function buildComparisonMarkdown(cmp: SoftwareComparisonResult): string {
  const lines = [
    `# Project X-Ray Software Comparison Report`,
    ``,
    `- **Comparison ID:** \`${cmp.id}\``,
    `- **Kind:** \`${cmp.kind.toUpperCase()}\``,
    `- **Baseline (Left):** \`${cmp.left.name}\` (\`${cmp.left.sha256}\`)`,
    `- **Candidate (Right):** \`${cmp.right.name}\` (\`${cmp.right.sha256}\`)`,
    `- **Byte-Identical:** ${cmp.identicalBytes ? "YES" : "NO"}`,
    `- **Generated:** ${cmp.createdAt}`,
    ``,
    `> ${cmp.note}`,
    ``,
    `## Summary`,
    `- Added items: **${cmp.summary.addedTotal}**`,
    `- Removed items: **${cmp.summary.removedTotal}**`,
    `- Modified items: **${cmp.summary.modifiedTotal}**`,
    `- Unchanged items: **${cmp.summary.unchangedTotal}**`,
    `- Certificate changed: **${cmp.summary.certificateChanged ? "YES" : "NO"}**`,
    ``,
  ];

  if (cmp.summary.newDangerousPermissions.length > 0) {
    lines.push(`### Newly Introduced Sensitive Permissions`, ...cmp.summary.newDangerousPermissions.map((p) => `- \`${p}\``), ``);
  }
  if (cmp.summary.changedExportedComponents.length > 0) {
    lines.push(`### Changed Exported Components`, ...cmp.summary.changedExportedComponents.map((c) => `- ${c}`), ``);
  }
  if (cmp.summary.newSecurityFindings.length > 0) {
    lines.push(`### Newly Detected Security Findings`, ...cmp.summary.newSecurityFindings.map((f) => `- ${f}`), ``);
  }

  lines.push(`## Metadata & Configuration Changes`, `| Field | Baseline | Candidate | Status |`, `| --- | --- | --- | --- |`);
  for (const m of [...cmp.metadata, ...cmp.manifestConfig]) {
    lines.push(`| ${m.field} | \`${m.before}\` | \`${m.after}\` | ${m.status} |`);
  }

  const emitSection = (title: string, diff: DiffList<string>) => {
    if (diff.added.length === 0 && diff.removed.length === 0 && diff.modified.length === 0) return;
    lines.push(``, `## ${title}`);
    for (const a of diff.added.slice(0, 40)) lines.push(`- [+] \`${a}\``);
    for (const r of diff.removed.slice(0, 40)) lines.push(`- [-] \`${r}\``);
    for (const m of diff.modified.slice(0, 40)) lines.push(`- [~] \`${m.key}\`: ${m.before} → ${m.after}`);
  };

  emitSection("Permissions", cmp.permissions);
  emitSection("Activities", cmp.activities);
  emitSection("Services", cmp.services);
  emitSection("Receivers", cmp.receivers);
  emitSection("Providers", cmp.providers);
  emitSection("Native Libraries / Dependencies", cmp.nativeLibraries);
  emitSection("DEX Files", cmp.dexFiles);
  emitSection("Resources", cmp.resources);
  emitSection("Signing Certificates", cmp.certificates);
  emitSection("Security Findings", cmp.findings);
  if (cmp.sections) emitSection("Binary Sections", cmp.sections);
  if (cmp.symbols) emitSection("Binary Symbols", cmp.symbols);

  return lines.join("\n") + "\n";
}
