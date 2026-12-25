import { randomUUID } from "node:crypto";
import type { ApkAnalysisResult } from "../apk/types.js";
import { SafeZipReader } from "../apk/zip-reader.js";
import { parseDexBuffer } from "./dex-parser.js";
import {
  detectWeakCryptoConstants,
  extractUrlsAndDomains,
  scanStringsForCredentials,
} from "./pattern-scanners.js";
import type {
  ApiUsageMatch,
  DexClassSummary,
  DexFieldSummary,
  DexHeaderMetadata,
  DexMethodSummary,
  StaticAnalysisResult,
  StaticFinding,
} from "./types.js";

const PERMISSION_COMBOS: Array<{
  name: string;
  required: string[];
  severity: StaticFinding["severity"];
  explanation: string;
  potentialImpact: string;
}> = [
  {
    name: "SMS Access + Network Connectivity",
    required: ["android.permission.READ_SMS", "android.permission.INTERNET"],
    severity: "medium",
    explanation: "The app declares both SMS reading and network socket permissions.",
    potentialImpact: "Could allow transmitting SMS contents (such as one-time passcodes) off-device if abused or compromised.",
  },
  {
    name: "Background Fine Location + Network Connectivity",
    required: ["android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.INTERNET"],
    severity: "medium",
    explanation: "The app can read precise GPS location continuously in the background and communicate over the network.",
    potentialImpact: "Creates a continuous location-tracking privacy surface; confirm explicit user consent and retention policy.",
  },
  {
    name: "Package Installation + Network Connectivity",
    required: ["android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INTERNET"],
    severity: "high",
    explanation: "The app can download content over the network and prompt installation of additional APKs.",
    potentialImpact: "Potential dropper / sideloading risk surface if download sources are not strictly authenticated.",
  },
  {
    name: "Accessibility Service + Overlay Permission",
    required: ["android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"],
    severity: "high",
    explanation: "Combining accessibility control with draw-over-other-apps overlays creates a high-privilege UI interception capability.",
    potentialImpact: "Commonly abused by banking trojans for screen reading and tap-jacking; verify legitimate assistive purpose.",
  },
  {
    name: "Camera + Microphone + Network Connectivity",
    required: ["android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.INTERNET"],
    severity: "low",
    explanation: "The app requests camera, audio recording, and network access.",
    potentialImpact: "Expected for video-calling apps, but represents a sensitive A/V surveillance surface if misused.",
  },
];

function classifyMethodUsage(m: DexMethodSummary): ApiUsageMatch | null {
  const c = m.className;
  const n = m.name;

  // Reflection
  if (
    (c === "java.lang.Class" && ["forName", "getMethod", "getDeclaredMethod", "getDeclaredField", "getField", "newInstance"].includes(n)) ||
    (c === "java.lang.reflect.Method" && n === "invoke") ||
    (c === "java.lang.reflect.Constructor" && n === "newInstance")
  ) {
    return {
      category: "reflection",
      className: c,
      methodName: n,
      signature: m.signature,
      dexPath: m.dexPath,
      note: "Reflective class/method lookup or invocation",
    };
  }

  // Dynamic code / command execution
  if (
    c === "dalvik.system.DexClassLoader" ||
    c === "dalvik.system.PathClassLoader" ||
    c === "dalvik.system.InMemoryDexClassLoader" ||
    (c === "java.lang.Runtime" && n === "exec") ||
    c === "java.lang.ProcessBuilder"
  ) {
    return {
      category: "dynamic-loading",
      className: c,
      methodName: n,
      signature: m.signature,
      dexPath: m.dexPath,
      note: "Dynamic bytecode loading or native command execution API",
    };
  }

  // Cryptography
  if (
    c.startsWith("javax.crypto.") ||
    (c.startsWith("java.security.") &&
      ["MessageDigest", "KeyGenerator", "KeyPairGenerator", "SecureRandom", "Signature", "KeyStore"].some((k) =>
        c.endsWith(`.${k}`)
      ))
  ) {
    return {
      category: "cryptography",
      className: c,
      methodName: n,
      signature: m.signature,
      dexPath: m.dexPath,
      note: "Cryptographic primitive / key management API",
    };
  }

  // WebView configuration & JS bridges
  if (
    (c === "android.webkit.WebSettings" &&
      [
        "setJavaScriptEnabled",
        "setAllowFileAccess",
        "setAllowUniversalAccessFromFileURLs",
        "setAllowFileAccessFromFileURLs",
        "setMixedContentMode",
      ].includes(n)) ||
    (c === "android.webkit.WebView" &&
      ["addJavascriptInterface", "setWebContentsDebuggingEnabled", "loadUrl", "evaluateJavascript"].includes(n)) ||
    (c === "android.webkit.WebViewClient" && n === "onReceivedSslError")
  ) {
    return {
      category: "webview",
      className: c,
      methodName: n,
      signature: m.signature,
      dexPath: m.dexPath,
      note: "WebView runtime behavior or security-sensitive setting",
    };
  }

  // Network
  if (
    c.startsWith("okhttp3.") ||
    c.startsWith("retrofit2.") ||
    c === "java.net.HttpURLConnection" ||
    c === "javax.net.ssl.HttpsURLConnection" ||
    c === "javax.net.ssl.TrustManager" ||
    c === "javax.net.ssl.X509TrustManager" ||
    c === "javax.net.ssl.HostnameVerifier"
  ) {
    return {
      category: "network",
      className: c,
      methodName: n,
      signature: m.signature,
      dexPath: m.dexPath,
      note: "HTTP/TLS networking or certificate verification API",
    };
  }

  // Storage
  if (c === "android.content.SharedPreferences" || c.startsWith("android.database.sqlite.")) {
    return {
      category: "storage",
      className: c,
      methodName: n,
      signature: m.signature,
      dexPath: m.dexPath,
      note: "Local app storage / SQLite persistence",
    };
  }

  return null;
}

/**
 * Advanced offline Static Analysis Engine for Android APKs.
 * Distinguishes CONFIRMED configuration findings from HEURISTIC code/string indicators.
 */
export function runAdvancedStaticAnalysisOnApk(
  apkFilePath: string,
  apkMeta: ApkAnalysisResult
): StaticAnalysisResult {
  const started = Date.now();
  const id = `sta_${randomUUID().replace(/-/g, "")}`;
  const limitations: string[] = [
    "DEX inspection parses header metadata, class/method/field symbol tables, and string pools without executing bytecode.",
    "Method references prove a symbol is referenced in the DEX method table, not which runtime arguments or branches execute.",
    "Heuristic indicators (credential patterns, weak crypto constants, permission combinations) require manual review before treating as vulnerabilities.",
  ];

  const dexFiles: DexHeaderMetadata[] = [];
  const allClasses: DexClassSummary[] = [];
  const allMethods: DexMethodSummary[] = [];
  const allFields: DexFieldSummary[] = [];
  const allStringsWithLoc: Array<{ value: string; location: string }> = [];
  let totalClasses = 0;
  let totalMethods = 0;
  let totalFields = 0;

  const zip = SafeZipReader.open(apkFilePath);
  try {
    const dexEntries = zip.entries.filter((e) => /^classes\d*\.dex$/i.test(e.safePath));
    for (const entry of dexEntries.slice(0, 12)) {
      try {
        const buf = zip.readEntryBuffer(entry, 32 * 1024 * 1024);
        const parsed = parseDexBuffer(buf, entry.safePath);
        dexFiles.push(parsed.metadata);
        totalClasses += parsed.totalClasses;
        totalMethods += parsed.totalMethods;
        totalFields += parsed.totalFields;

        allClasses.push(...parsed.classes);
        allMethods.push(...parsed.methods);
        allFields.push(...parsed.fields);

        for (const s of parsed.strings) {
          if (s.length >= 3 && s.length <= 2048) {
            allStringsWithLoc.push({ value: s, location: entry.safePath });
          }
        }
      } catch (err) {
        limitations.push(
          `Could not fully parse ${entry.safePath}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    // Also scan small JSON/XML/properties text files inside assets/ for URLs & credential patterns
    const assetTextEntries = zip.entries.filter(
      (e) => /^assets\/.+\.(json|xml|txt|properties|cfg|conf|ini|js)$/i.test(e.safePath) && e.uncompressedSize <= 512 * 1024
    );
    for (const entry of assetTextEntries.slice(0, 30)) {
      try {
        const text = zip.readEntryBuffer(entry, 512 * 1024).toString("utf8");
        for (const line of text.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (trimmed.length >= 6 && trimmed.length <= 1024) {
            allStringsWithLoc.push({ value: trimmed, location: entry.safePath });
          }
        }
      } catch {
        // Ignore unreadable assets
      }
    }
  } finally {
    zip.close();
  }

  // Package inventory
  const pkgCounts = new Map<string, number>();
  for (const c of allClasses) {
    pkgCounts.set(c.packageName, (pkgCounts.get(c.packageName) ?? 0) + 1);
  }
  const packages = [...pkgCounts.entries()]
    .map(([name, classCount]) => ({ name, classCount }))
    .sort((a, b) => b.classCount - a.classCount)
    .slice(0, 150);

  // API classification
  const apiUsage: ApiUsageMatch[] = [];
  const reflectionIndicators: ApiUsageMatch[] = [];
  const cryptoUsage: ApiUsageMatch[] = [];
  const webviewIndicators: ApiUsageMatch[] = [];
  const seenApi = new Set<string>();

  for (const m of allMethods) {
    const match = classifyMethodUsage(m);
    if (!match) continue;
    const key = `${match.category}:${match.signature}`;
    if (seenApi.has(key)) continue;
    seenApi.add(key);
    apiUsage.push(match);
    if (match.category === "reflection") reflectionIndicators.push(match);
    if (match.category === "cryptography") cryptoUsage.push(match);
    if (match.category === "webview") webviewIndicators.push(match);
  }

  const cryptoWeakConstants = detectWeakCryptoConstants(allStringsWithLoc);
  const { urls, uniqueDomains } = extractUrlsAndDomains(allStringsWithLoc);
  const credentialHits = scanStringsForCredentials(allStringsWithLoc);

  // Suspicious permission combinations
  const declaredPermSet = new Set(apkMeta.permissions.map((p) => p.name));
  const permissionCombinations = PERMISSION_COMBOS.filter((combo) =>
    combo.required.every((p) => declaredPermSet.has(p))
  ).map((combo) => ({
    name: combo.name,
    permissions: combo.required,
    severity: combo.severity,
    explanation: combo.explanation,
    potentialImpact: combo.potentialImpact,
  }));

  // Build rich, honest findings (CONFIRMED vs HEURISTIC)
  const findings: StaticFinding[] = [];
  const addFinding = (f: Omit<StaticFinding, "id">) => {
    findings.push({ id: `fnd_${findings.length + 1}`, ...f });
  };

  // --- CONFIRMED configuration findings from decoded AndroidManifest / Network Config ---
  if (apkMeta.app.debuggable === true) {
    addFinding({
      ruleId: "config.debuggable",
      name: "Application Debuggable Enabled",
      severity: "high",
      confidence: "confirmed",
      category: "configuration",
      technicalEvidence: 'android:debuggable="true" on <application>',
      location: "AndroidManifest.xml",
      explanation: "The manifest explicitly enables runtime debugging for this Android package.",
      potentialImpact: "Attackers with local/ADB access can attach a debugger, dump memory, inspect private storage, and bypass client-side checks.",
      remediation: "Set android:debuggable=\"false\" (or omit it) in release builds.",
    });
  }

  if (apkMeta.app.allowBackup === true) {
    addFinding({
      ruleId: "config.allow-backup",
      name: "Application Backup Allowed",
      severity: "low",
      confidence: "confirmed",
      category: "configuration",
      technicalEvidence: 'android:allowBackup="true" on <application>',
      location: "AndroidManifest.xml",
      explanation: "Backups of app data directories are permitted by the manifest.",
      potentialImpact: "Sensitive tokens, preferences, or cached databases may be copied via backup mechanisms if not excluded.",
      remediation: "Set android:allowBackup=\"false\" or supply strict android:dataExtractionRules.",
    });
  }

  if (apkMeta.app.usesCleartextTraffic === true || apkMeta.networkSecurity.baseCleartextPermitted === true) {
    addFinding({
      ruleId: "config.cleartext-traffic",
      name: "Cleartext HTTP Traffic Permitted",
      severity: "medium",
      confidence: "confirmed",
      category: "network",
      technicalEvidence:
        apkMeta.networkSecurity.baseCleartextPermitted === true
          ? 'cleartextTrafficPermitted="true" in <base-config>'
          : 'android:usesCleartextTraffic="true" on <application>',
      location: apkMeta.networkSecurity.configPath ?? "AndroidManifest.xml",
      explanation: "Unencrypted HTTP traffic is allowed globally by the application configuration.",
      potentialImpact: "Network observers on hostile Wi-Fi or ISP paths can read or tamper with API requests and credentials.",
      remediation: "Disable cleartext traffic globally and enforce HTTPS with TLS 1.2+.",
    });
  }

  if (apkMeta.networkSecurity.trustsUserCertificates) {
    addFinding({
      ruleId: "config.trusts-user-ca",
      name: "User-Installed CA Certificates Trusted",
      severity: "medium",
      confidence: "confirmed",
      category: "network",
      technicalEvidence: '<certificates src="user" /> inside network security config',
      location: apkMeta.networkSecurity.configPath ?? "res/xml/network_security_config.xml",
      explanation: "The network security configuration accepts user-added certificate authorities outside debug builds.",
      potentialImpact: "Reduces resistance to TLS interception proxies on managed or compromised devices.",
      remediation: "Restrict release trust anchors to src=\"system\" and move user CA trust into <debug-overrides>.",
    });
  }

  // Exported components without permission
  const allComponents = [
    ...apkMeta.components.activities,
    ...apkMeta.components.activityAliases,
    ...apkMeta.components.services,
    ...apkMeta.components.receivers,
    ...apkMeta.components.providers,
  ];
  for (const c of allComponents) {
    if (c.securityFlags.includes("exported-no-permission")) {
      addFinding({
        ruleId: `component.exported.${c.kind}`,
        name: `Exported ${c.kind} without permission guard`,
        severity: c.kind === "provider" || c.kind === "service" ? "medium" : "low",
        confidence: c.exportedSource === "explicit" ? "confirmed" : "heuristic",
        category: "component-security",
        technicalEvidence: `${c.kind} ${c.name} (exported=${String(c.exported)}, source=${c.exportedSource}, permission=null)`,
        location: `AndroidManifest.xml -> ${c.name}`,
        explanation: "This component is reachable by other apps on the device without requiring a custom permission.",
        potentialImpact: "External apps may send crafted Intents or query data exposed by this component.",
        remediation: "Set android:exported=\"false\" if internal, or guard it with a signature-level permission.",
      });
    }
  }

  // --- HEURISTIC indicators (never overstated as confirmed vulnerabilities) ---
  for (const combo of permissionCombinations) {
    addFinding({
      ruleId: `perms.combo.${combo.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
      name: `Permission Combination: ${combo.name}`,
      severity: combo.severity,
      confidence: "heuristic",
      category: "permissions",
      technicalEvidence: combo.permissions.join(" + "),
      location: "AndroidManifest.xml <uses-permission>",
      explanation: combo.explanation,
      potentialImpact: combo.potentialImpact,
      remediation: "Verify every permission in this combination is required for core user functionality and minimize scope.",
    });
  }

  for (const wv of webviewIndicators) {
    const isHighRiskMethod = [
      "addJavascriptInterface",
      "setAllowUniversalAccessFromFileURLs",
      "setAllowFileAccessFromFileURLs",
      "setWebContentsDebuggingEnabled",
    ].includes(wv.methodName);
    addFinding({
      ruleId: `webview.${wv.methodName}`,
      name: `WebView API Referenced: ${wv.methodName}`,
      severity: isHighRiskMethod ? "medium" : "info",
      confidence: "heuristic",
      category: "webview",
      technicalEvidence: wv.signature,
      location: wv.dexPath,
      explanation: `DEX method table references ${wv.className}.${wv.methodName}. Static symbol presence does not prove the actual runtime boolean argument passed.`,
      potentialImpact: isHighRiskMethod
        ? "If enabled with untrusted web content, could expose native Java/Kotlin methods, local files, or remote debugging."
        : "Review WebView configuration to ensure only trusted HTTPS origins are loaded.",
      remediation: "Disable file/universal URL access, keep WebView debugging off in release, and restrict JS bridges to vetted origins.",
    });
  }

  for (const wc of cryptoWeakConstants) {
    addFinding({
      ruleId: `crypto.weak-constant`,
      name: `Weak Cryptographic Algorithm Constant: ${wc.value}`,
      severity: "low",
      confidence: "heuristic",
      category: "cryptography",
      technicalEvidence: `String constant "${wc.value}" in ${wc.location}`,
      location: wc.location,
      explanation: `${wc.note} Because this is a string-pool observation, confirm whether it is passed to a security-sensitive Cipher/MessageDigest call.`,
      potentialImpact: "If used for sensitive data or authentication, could weaken confidentiality or integrity guarantees.",
      remediation: "Prefer AES-256-GCM (authenticated encryption) and SHA-256/SHA-512 for integrity.",
    });
  }

  if (reflectionIndicators.length > 0) {
    addFinding({
      ruleId: "reflection.usage",
      name: `Java/Kotlin Reflection APIs Referenced (${reflectionIndicators.length})`,
      severity: "info",
      confidence: "heuristic",
      category: "reflection",
      technicalEvidence: reflectionIndicators.slice(0, 4).map((r) => r.signature).join(" | "),
      location: reflectionIndicators[0].dexPath,
      explanation: "The bytecode references reflective lookup or invocation APIs (common in frameworks, DI, or dynamic wrappers).",
      potentialImpact: "Hides true call targets from static analysis and can occasionally be abused to access internal APIs.",
      remediation: "Confirm reflection targets are strictly allowlisted and not derived from untrusted user input.",
    });
  }

  for (const hit of credentialHits) {
    addFinding({
      ruleId: hit.ruleId,
      name: `Potential Hardcoded Credential (${hit.patternName})`,
      severity: hit.ruleId.includes("private-key") || hit.ruleId.includes("stripe-live") ? "high" : "medium",
      confidence: "heuristic",
      category: "credentials",
      technicalEvidence: `Masked value: ${hit.maskedValue} (entropy ${hit.entropy})`,
      location: hit.location,
      explanation: `${hit.note} Static pattern detection cannot prove whether the credential is active, revoked, or a non-production key.`,
      potentialImpact: "If active and insufficiently restricted, embedded secrets can be extracted from shipped client artifacts.",
      remediation: "Rotate exposed credentials immediately and move secret operations to a secured backend service.",
    });
  }

  const cleartextUrls = urls.filter((u) => u.isCleartext);
  if (cleartextUrls.length > 0) {
    addFinding({
      ruleId: "network.cleartext-urls",
      name: `${cleartextUrls.length} Embedded Cleartext HTTP/WS URL(s)`,
      severity: "low",
      confidence: "heuristic",
      category: "network",
      technicalEvidence: cleartextUrls.slice(0, 3).map((u) => u.url).join(", "),
      location: cleartextUrls[0].location,
      explanation: "Found unencrypted http:// or ws:// endpoints in string pools/assets (may include harmless docs or localhost constants).",
      potentialImpact: "If used in production network calls, traffic is vulnerable to eavesdropping or modification.",
      remediation: "Migrate active endpoints to HTTPS/WSS.",
    });
  }

  const counts = {
    confirmedFindings: findings.filter((f) => f.confidence === "confirmed").length,
    heuristicFindings: findings.filter((f) => f.confidence === "heuristic").length,
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    info: findings.filter((f) => f.severity === "info").length,
  };

  return {
    schemaVersion: "project-xray.static.v1",
    id,
    apkAnalysisId: apkMeta.id,
    projectId: apkMeta.projectId,
    targetName: apkMeta.file.name,
    targetSha256: apkMeta.file.sha256,
    analyzedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    dexFiles,
    packages,
    classes: allClasses.slice(0, 500),
    classesTotal: totalClasses,
    methodsSample: allMethods.slice(0, 800),
    methodsTotal: totalMethods,
    fieldsSample: allFields.slice(0, 600),
    fieldsTotal: totalFields,
    hierarchy: allClasses
      .filter((c) => c.superClass || c.interfaces.length > 0)
      .slice(0, 400)
      .map((c) => ({ className: c.name, superClass: c.superClass, interfaces: c.interfaces })),
    apiUsage: apiUsage.slice(0, 300),
    reflectionIndicators,
    cryptoUsage,
    cryptoWeakConstants,
    webviewIndicators,
    urls,
    uniqueDomains,
    credentialHits,
    permissionCombinations,
    findings,
    counts,
    limitations,
  };
}
