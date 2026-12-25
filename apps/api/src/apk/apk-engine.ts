import { createHash, randomUUID } from "node:crypto";
import { closeSync, openSync, readSync, statSync } from "node:fs";
import type { ReaAdapter } from "../rea-adapter.js";
import { parseArsc, type ArscIndex } from "./arsc-parser.js";
import { decodeAxml } from "./axml-parser.js";
import { inspectApkCertificates } from "./cert-inspector.js";
import { extractManifestMetadata } from "./manifest-parser.js";
import { inspectNetworkSecurityConfig } from "./network-security.js";
import type {
  ApkAnalysisResult,
  ApkFileEntrySummary,
  ApkSecurityFinding,
  ApkStructureSummary,
} from "./types.js";
import {
  ApkValidationError,
  DEFAULT_APK_ZIP_LIMITS,
  SafeZipReader,
  type ZipLimits,
} from "./zip-reader.js";

export interface AnalyzeApkOptions {
  filePath: string;
  originalName: string;
  projectId?: string | null;
  rea?: ReaAdapter;
  limits?: ZipLimits;
  onProgress?: (pct: number, stage: string) => void;
  logger?: (msg: string) => void;
}

export function computeFileHashes(filePath: string): { sha256: string; sha1: string; sizeBytes: number } {
  const sha256 = createHash("sha256");
  const sha1 = createHash("sha1");
  const stat = statSync(filePath);
  const fd = openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    let n = 0;
    while ((n = readSync(fd, buf, 0, buf.length, null)) > 0) {
      const slice = n === buf.length ? buf : buf.subarray(0, n);
      sha256.update(slice);
      sha1.update(slice);
    }
    return {
      sha256: sha256.digest("hex"),
      sha1: sha1.digest("hex"),
      sizeBytes: stat.size,
    };
  } finally {
    closeSync(fd);
  }
}

/**
 * Core offline APK Intelligence Engine for Project X-Ray.
 * Never installs, writes extracted entries to disk, or executes target code.
 * Treats all bytes as untrusted input with strict size/entry/ratio caps.
 */
export async function analyzeApkFile(options: AnalyzeApkOptions): Promise<ApkAnalysisResult> {
  const started = Date.now();
  const id = `apk_${randomUUID().replace(/-/g, "")}`;
  const progress = options.onProgress ?? (() => {});
  const log = options.logger ?? (() => {});
  const limits = options.limits ?? DEFAULT_APK_ZIP_LIMITS;
  const limitations: string[] = [
    "Static offline analysis only: the APK is never installed or executed.",
    "Full Java/Kotlin DEX decompilation requires optional JADX (REA_JADX_MCP_JAR).",
  ];
  const errors: string[] = [];

  progress(5, "Hashing APK file (SHA-256 & SHA-1)...");
  log(`[APK:${id}] Starting analysis for ${options.originalName}`);
  const hashes = computeFileHashes(options.filePath);

  progress(15, "Validating ZIP structure and safety limits...");
  const zip = SafeZipReader.open(options.filePath, limits);

  try {
    if (zip.suspiciousPaths.length > 0) {
      limitations.push(
        `Detected ${zip.suspiciousPaths.length} suspicious archive path(s) (e.g. path traversal or NUL bytes); entries were sanitized and never written to disk.`
      );
    }

    // Require AndroidManifest.xml to classify as a valid APK
    const manifestEntry = zip.entryMap.get("AndroidManifest.xml");
    if (!manifestEntry) {
      throw new ApkValidationError(
        "MISSING_MANIFEST",
        "ZIP archive is missing AndroidManifest.xml at the root — not a valid Android APK."
      );
    }

    // 1. Parse resources.arsc (optional, best-effort for app name & icon resolution)
    progress(30, "Resolving resources.arsc...");
    let arsc: ArscIndex | null = null;
    const arscEntry = zip.entryMap.get("resources.arsc");
    if (arscEntry && !arscEntry.encrypted && arscEntry.uncompressedSize <= 24 * 1024 * 1024) {
      try {
        arsc = parseArsc(zip.readEntryBuffer(arscEntry, 24 * 1024 * 1024));
      } catch (err) {
        limitations.push(`resources.arsc could not be fully parsed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    // 2. Decode & parse AndroidManifest.xml
    progress(45, "Decoding AndroidManifest.xml...");
    let manifestFormat: "binary-axml" | "plain-xml" | "unknown" = "unknown";
    let manifestXml: string | null = null;
    let manifestParsed = false;
    const parseWarnings: string[] = [];
    let parsedMeta = extractManifestMetadata(null, arsc);

    try {
      const manifestBuf = zip.readEntryBuffer(manifestEntry, 8 * 1024 * 1024);
      const decoded = decodeAxml(manifestBuf);
      manifestFormat = decoded.format;
      manifestXml = decoded.xml.slice(0, 250_000);
      parseWarnings.push(...decoded.warnings);
      parsedMeta = extractManifestMetadata(decoded.root, arsc);
      manifestParsed = Boolean(decoded.root || decoded.format === "plain-xml");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      errors.push(`AndroidManifest.xml parse failed: ${msg}`);
      parseWarnings.push(msg);
    }

    // 3. Extract application icon safely (PNG/WebP/JPEG magic-byte checked, size-capped)
    progress(58, "Extracting application icon...");
    const icon = extractAppIcon(zip, [parsedMeta.iconRef, parsedMeta.roundIconRef]);

    // 4. Inspect Network Security Configuration
    progress(68, "Inspecting network security configuration...");
    const networkSecurity = inspectNetworkSecurityConfig(
      zip,
      parsedMeta.networkSecurityConfigRef,
      parsedMeta.usesCleartextTraffic
    );

    // 5. Inspect signing certificates (REA inspect_apk_signature + META-INF X.509 fallback)
    progress(78, "Inspecting signing certificates...");
    const signing = await inspectApkCertificates(options.filePath, zip, options.rea);

    // 6. Inspect APK file structure (DEX versions, native ABIs, largest files, categories)
    progress(90, "Cataloging APK structure & native libraries...");
    const structure = buildStructureSummary(zip);

    // 7. Compute real deterministic security findings
    const allComponents = [
      ...parsedMeta.activities,
      ...parsedMeta.activityAliases,
      ...parsedMeta.services,
      ...parsedMeta.receivers,
      ...parsedMeta.providers,
    ];
    const exportedComponents = allComponents.filter((c) => c.exported === true);
    const exportedNoPerm = exportedComponents.filter((c) => c.securityFlags.includes("exported-no-permission"));

    const findings = deriveFindings({
      debuggable: parsedMeta.debuggable,
      allowBackup: parsedMeta.allowBackup,
      testOnly: parsedMeta.testOnly,
      targetSdk: parsedMeta.targetSdkVersion,
      usesCleartext: parsedMeta.usesCleartextTraffic,
      networkSecurity,
      exportedNoPerm,
      permissions: parsedMeta.permissions,
      signingSchemes: signing.schemes,
      suspiciousPaths: zip.suspiciousPaths,
    });

    progress(100, "APK analysis complete.");
    log(`[APK:${id}] Completed in ${Date.now() - started}ms (${findings.length} findings, ${parsedMeta.permissions.length} permissions).`);

    return {
      schemaVersion: "project-xray.apk.v1",
      id,
      projectId: options.projectId ?? null,
      analyzedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      file: {
        name: options.originalName,
        sizeBytes: hashes.sizeBytes,
        sha256: hashes.sha256,
        sha1: hashes.sha1,
        isValidApk: true,
      },
      app: {
        label: parsedMeta.label,
        labelRaw: parsedMeta.labelRaw,
        packageName: parsedMeta.packageName,
        versionName: parsedMeta.versionName,
        versionCode: parsedMeta.versionCode,
        minSdkVersion: parsedMeta.minSdkVersion,
        targetSdkVersion: parsedMeta.targetSdkVersion,
        maxSdkVersion: parsedMeta.maxSdkVersion,
        compileSdkVersion: parsedMeta.compileSdkVersion,
        platformBuildVersionName: parsedMeta.platformBuildVersionName,
        debuggable: parsedMeta.debuggable,
        allowBackup: parsedMeta.allowBackup,
        usesCleartextTraffic: parsedMeta.usesCleartextTraffic,
        testOnly: parsedMeta.testOnly,
        extractNativeLibs: parsedMeta.extractNativeLibs,
        networkSecurityConfigRef: parsedMeta.networkSecurityConfigRef,
        icon,
      },
      manifest: {
        parsed: manifestParsed,
        format: manifestFormat,
        rawXml: manifestXml,
        parseWarnings,
      },
      permissions: parsedMeta.permissions,
      components: {
        activities: parsedMeta.activities,
        activityAliases: parsedMeta.activityAliases,
        services: parsedMeta.services,
        receivers: parsedMeta.receivers,
        providers: parsedMeta.providers,
        totals: {
          all: allComponents.length,
          exported: exportedComponents.length,
          exportedWithoutPermission: exportedNoPerm.length,
        },
      },
      networkSecurity,
      signing,
      structure,
      findings,
      limitations,
      errors,
    };
  } finally {
    zip.close();
  }
}

function extractAppIcon(
  zip: SafeZipReader,
  preferredRefs: Array<string | null>
): ApkAnalysisResult["app"]["icon"] {
  const candidates: string[] = [];
  for (const r of preferredRefs) {
    if (r && !r.startsWith("@0x") && /\.(png|webp|jpg|jpeg)$/i.test(r)) {
      candidates.push(r);
    }
  }
  // Heuristic fallback for highest-resolution launcher icon PNG/WebP
  const densityOrder = ["xxxhdpi", "xxhdpi", "xhdpi", "hdpi", "mdpi"];
  const iconEntries = zip.entries
    .filter((e) => /^res\/(mipmap|drawable)[^/]*\/(ic_launcher|app_icon|icon).*\.(png|webp|jpg|jpeg)$/i.test(e.safePath))
    .sort((a, b) => {
      const aRank = densityOrder.findIndex((d) => a.safePath.includes(d));
      const bRank = densityOrder.findIndex((d) => b.safePath.includes(d));
      return (aRank === -1 ? 99 : aRank) - (bRank === -1 ? 99 : bRank);
    });
  for (const e of iconEntries) candidates.push(e.safePath);

  for (const path of candidates) {
    const entry = zip.entryMap.get(path);
    if (!entry || entry.encrypted || entry.uncompressedSize === 0 || entry.uncompressedSize > 2 * 1024 * 1024) continue;
    try {
      const buf = zip.readEntryBuffer(entry, 2 * 1024 * 1024);
      const mimeType = detectRasterImageMime(buf);
      if (!mimeType) continue; // Reject non-image or SVG bytes
      return {
        extracted: true,
        path,
        mimeType,
        sizeBytes: buf.length,
        dataUri: `data:${mimeType};base64,${buf.toString("base64")}`,
      };
    } catch {
      continue;
    }
  }

  return { extracted: false, path: null, mimeType: null, sizeBytes: 0, dataUri: null };
}

function detectRasterImageMime(buf: Buffer): string | null {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return "image/png";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

function categorizeEntry(path: string): ApkFileEntrySummary["category"] {
  if (path === "AndroidManifest.xml") return "manifest";
  if (/^classes\d*\.dex$/i.test(path)) return "dex";
  if (/^lib\/[^/]+\/.+\.so$/i.test(path)) return "native-lib";
  if (/^META-INF\//i.test(path)) return "signature";
  if (/^assets\//i.test(path)) return "asset";
  if (/^res\//i.test(path) || path === "resources.arsc") return "resource";
  if (/^kotlin\//i.test(path)) return "kotlin";
  return "other";
}

function buildStructureSummary(zip: SafeZipReader): ApkStructureSummary {
  const dexFiles: ApkStructureSummary["dexFiles"] = [];
  const nativeLibs: ApkStructureSummary["nativeLibs"] = {};
  const metaInfFiles: string[] = [];
  let totalCompressedBytes = 0;
  let totalUncompressedBytes = 0;
  let assetCount = 0;
  let resourceCount = 0;
  let encryptedEntryCount = 0;
  const allSummaries: ApkFileEntrySummary[] = [];

  for (const e of zip.entries) {
    totalCompressedBytes += e.compressedSize;
    totalUncompressedBytes += e.uncompressedSize;
    if (e.encrypted) encryptedEntryCount++;

    const category = categorizeEntry(e.safePath);
    allSummaries.push({
      path: e.safePath || e.rawName,
      compressedSize: e.compressedSize,
      uncompressedSize: e.uncompressedSize,
      compressionMethod: e.compressionMethod,
      encrypted: e.encrypted,
      category,
    });

    if (category === "dex") {
      const head = zip.peekEntryBytes(e, 8);
      let dexVersion: string | null = null;
      if (head && head.length >= 7 && head.subarray(0, 4).toString("ascii") === "dex\n") {
        dexVersion = head.subarray(4, 7).toString("ascii");
      }
      dexFiles.push({ path: e.safePath, sizeBytes: e.uncompressedSize, dexVersion });
    } else if (category === "native-lib") {
      const parts = e.safePath.split("/");
      const abi = parts[1] ?? "unknown";
      const name = parts.slice(2).join("/");
      if (!nativeLibs[abi]) nativeLibs[abi] = [];
      nativeLibs[abi].push({ path: e.safePath, name, sizeBytes: e.uncompressedSize });
    } else if (category === "asset") {
      assetCount++;
    } else if (category === "resource") {
      resourceCount++;
    } else if (category === "signature") {
      metaInfFiles.push(e.safePath);
    }
  }

  const largestEntries = [...allSummaries]
    .sort((a, b) => b.uncompressedSize - a.uncompressedSize)
    .slice(0, 15)
    .map((e) => ({ path: e.path, uncompressedSize: e.uncompressedSize, category: e.category }));

  return {
    totalEntries: zip.entries.length,
    totalCompressedBytes,
    totalUncompressedBytes,
    dexFiles,
    nativeLibs,
    nativeAbis: Object.keys(nativeLibs).sort(),
    hasResourcesArsc: zip.entryMap.has("resources.arsc"),
    hasAssets: assetCount > 0,
    assetCount,
    resourceCount,
    metaInfFiles: metaInfFiles.slice(0, 50),
    encryptedEntryCount,
    suspiciousPaths: zip.suspiciousPaths,
    largestEntries,
    entriesPreview: allSummaries.slice(0, 200),
  };
}

function deriveFindings(input: {
  debuggable: boolean | null;
  allowBackup: boolean | null;
  testOnly: boolean | null;
  targetSdk: number | null;
  usesCleartext: boolean | null;
  networkSecurity: ApkAnalysisResult["networkSecurity"];
  exportedNoPerm: ApkAnalysisResult["components"]["activities"];
  permissions: ApkAnalysisResult["permissions"];
  signingSchemes: string[];
  suspiciousPaths: string[];
}): ApkSecurityFinding[] {
  const findings: ApkSecurityFinding[] = [];

  if (input.suspiciousPaths.length > 0) {
    findings.push({
      id: "apk.zip-slip-paths",
      severity: "high",
      title: "Suspicious archive entry paths (possible Zip-Slip)",
      observation: `${input.suspiciousPaths.length} entry path(s) contain traversal or invalid characters (e.g. ${input.suspiciousPaths[0]}).`,
      remediation: "Reject or sanitize untrusted archive entries before extraction.",
      location: "ZIP Central Directory",
    });
  }

  if (input.debuggable === true) {
    findings.push({
      id: "apk.debuggable",
      severity: "high",
      title: "Application is debuggable",
      observation: "android:debuggable=\"true\" allows attaching debuggers and inspecting runtime memory/data.",
      remediation: "Set android:debuggable=\"false\" (or omit it) in release builds.",
      location: "AndroidManifest.xml <application>",
    });
  }

  if (input.usesCleartext === true || input.networkSecurity.baseCleartextPermitted === true) {
    findings.push({
      id: "apk.cleartext-traffic",
      severity: "medium",
      title: "Cleartext HTTP traffic permitted",
      observation: "The app permits unencrypted HTTP requests, exposing traffic to interception on untrusted networks.",
      remediation: "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS in network_security_config.xml.",
      location: input.networkSecurity.configPath ?? "AndroidManifest.xml",
    });
  }

  if (input.networkSecurity.trustsUserCertificates) {
    findings.push({
      id: "apk.trusts-user-ca",
      severity: "medium",
      title: "Trusts user-installed CA certificates",
      observation: "network_security_config.xml allows user CA trust anchors, easing TLS interception.",
      remediation: "Restrict release trust anchors to system CAs only.",
      location: input.networkSecurity.configPath ?? "res/xml/network_security_config.xml",
    });
  }

  if (input.allowBackup === true) {
    findings.push({
      id: "apk.allow-backup",
      severity: "low",
      title: "Application backup enabled",
      observation: "android:allowBackup=\"true\" can permit local/cloud backups of app data unless restricted.",
      remediation: "Set android:allowBackup=\"false\" or define strict dataExtractionRules.",
      location: "AndroidManifest.xml <application>",
    });
  }

  if (input.testOnly === true) {
    findings.push({
      id: "apk.test-only",
      severity: "low",
      title: "Marked as testOnly",
      observation: "android:testOnly=\"true\" indicates a non-production development build.",
      remediation: "Rebuild with testOnly disabled for production distribution.",
      location: "AndroidManifest.xml <application>",
    });
  }

  if (input.exportedNoPerm.length > 0) {
    findings.push({
      id: "apk.exported-components",
      severity: "medium",
      title: `${input.exportedNoPerm.length} exported component(s) without permission guard`,
      observation: `Examples: ${input.exportedNoPerm.slice(0, 4).map((c) => c.name).join(", ")}.`,
      remediation: "Set android:exported=\"false\" for internal components or protect exported endpoints with a signature permission.",
      location: "AndroidManifest.xml",
    });
  }

  const dangerousCount = input.permissions.filter((p) => p.riskLevel === "dangerous").length;
  if (dangerousCount > 0) {
    findings.push({
      id: "apk.dangerous-permissions",
      severity: "info",
      title: `${dangerousCount} sensitive/dangerous permission(s) declared`,
      observation: input.permissions
        .filter((p) => p.riskLevel === "dangerous")
        .slice(0, 6)
        .map((p) => p.name.replace("android.permission.", ""))
        .join(", "),
      remediation: "Confirm each sensitive permission is strictly necessary and requested at runtime.",
      location: "AndroidManifest.xml <uses-permission>",
    });
  }

  if (input.targetSdk !== null && input.targetSdk < 31) {
    findings.push({
      id: "apk.outdated-target-sdk",
      severity: "low",
      title: `Older targetSdkVersion (${input.targetSdk})`,
      observation: "Targeting below Android 12 (API 31) skips modern component-export and platform hardening rules.",
      remediation: "Upgrade targetSdkVersion to a currently supported Android API level.",
      location: "AndroidManifest.xml <uses-sdk>",
    });
  }

  if (input.signingSchemes.length === 0) {
    findings.push({
      id: "apk.unsigned",
      severity: "medium",
      title: "No signing certificates detected",
      observation: "Neither APK Signature Scheme blocks nor META-INF certificates were found.",
      remediation: "Verify APK integrity and ensure release builds are signed with v2/v3 schemes.",
      location: "META-INF / APK Signature Block",
    });
  }

  return findings;
}
