import type { ApkAnalysisResult } from "../apk/types.js";
import type { BinaryAnalysisResult } from "../binary/types.js";
import { buildStringIntelligence } from "../intel/string-intel-engine.js";
import type { StaticAnalysisResult } from "../static/types.js";
import type { XRayStore } from "../store.js";

export type SecuritySeverity = "critical" | "high" | "medium" | "low" | "informational";
export type SecurityConfidence = "confirmed" | "suspected" | "informational";

export interface SecurityRuleDefinition {
  ruleId: string;
  area: string;
  severity: SecuritySeverity;
  defaultConfidence: SecurityConfidence;
  baseWeight: number;
  detectionMethod: string;
  summary: string;
}

export interface SecurityAssessmentFinding {
  id: string;
  ruleId: string;
  area: string;
  title: string;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  detectionMethod: string;
  weightContribution: number;
  sourceName: string;
  sourceLocation: string;
  technicalEvidence: string;
  explanation: string;
  potentialConsequences: string;
  remediation: string;
}

export interface SecurityAssessmentReport {
  schemaVersion: "project-xray.security-assessment.v1";
  generatedAt: string;
  scope: { kind: "workspace" | "project"; projectId: string | null; label: string };
  riskScore: {
    score: number; // 0-100
    maxScore: 100;
    band: "Minimal" | "Low" | "Moderate" | "Elevated" | "High";
    rawWeightedTotal: number;
    formula: string;
    severityWeights: Record<SecuritySeverity, number>;
    confidenceMultipliers: Record<SecurityConfidence, number>;
    disclaimer: string;
  };
  counts: {
    total: number;
    confirmed: number;
    suspected: number;
    informational: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  byArea: Array<{ area: string; count: number; confirmed: number; suspected: number; informational: number }>;
  findings: SecurityAssessmentFinding[];
  ruleCatalog: SecurityRuleDefinition[];
  limitations: string[];
}

export const SEVERITY_WEIGHTS: Record<SecuritySeverity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  informational: 0,
};

export const CONFIDENCE_MULTIPLIERS: Record<SecurityConfidence, number> = {
  confirmed: 1.0,
  suspected: 0.5,
  informational: 0.0,
};

export const RULE_CATALOG: SecurityRuleDefinition[] = [
  { ruleId: "SEC-APK-001", area: "Debuggable Builds", severity: "high", defaultConfidence: "confirmed", baseWeight: 15, detectionMethod: "manifest-attribute", summary: "android:debuggable=\"true\" enabled on <application>" },
  { ruleId: "SEC-APK-002", area: "Insecure App Config", severity: "high", defaultConfidence: "confirmed", baseWeight: 15, detectionMethod: "zip-path-audit", summary: "Zip-Slip / path-traversal archive entry detected" },
  { ruleId: "SEC-APK-003", area: "Cleartext Traffic", severity: "medium", defaultConfidence: "confirmed", baseWeight: 8, detectionMethod: "manifest-attribute", summary: "Cleartext HTTP traffic permitted globally" },
  { ruleId: "SEC-APK-004", area: "Network Configuration", severity: "medium", defaultConfidence: "confirmed", baseWeight: 8, detectionMethod: "network-security-config", summary: "User-installed CA certificates trusted outside debug-overrides" },
  { ruleId: "SEC-APK-005", area: "Backup Exposure", severity: "low", defaultConfidence: "confirmed", baseWeight: 3, detectionMethod: "manifest-attribute", summary: "android:allowBackup=\"true\" enables data backup" },
  { ruleId: "SEC-APK-006", area: "Exported Components", severity: "medium", defaultConfidence: "confirmed", baseWeight: 8, detectionMethod: "manifest-component-audit", summary: "Exported component reachable without permission guard" },
  { ruleId: "SEC-APK-007", area: "Dangerous Permissions", severity: "informational", defaultConfidence: "informational", baseWeight: 0, detectionMethod: "permission-policy", summary: "Sensitive Android permission declared (review necessity)" },
  { ruleId: "SEC-APK-008", area: "Insecure App Config", severity: "low", defaultConfidence: "confirmed", baseWeight: 3, detectionMethod: "manifest-attribute", summary: "android:testOnly=\"true\" or unsigned release artifact" },
  { ruleId: "SEC-DEP-001", area: "Outdated Dependencies", severity: "low", defaultConfidence: "confirmed", baseWeight: 3, detectionMethod: "dependency-version-check", summary: "Outdated targetSdkVersion or legacy runtime constraint" },
  { ruleId: "SEC-CRY-001", area: "Weak Cryptography", severity: "medium", defaultConfidence: "suspected", baseWeight: 8, detectionMethod: "dex-string-constant", summary: "Weak cipher/hash algorithm constant referenced (ECB/DES/RC4/MD5/SHA-1)" },
  { ruleId: "SEC-SEC-001", area: "Hardcoded Secrets", severity: "high", defaultConfidence: "suspected", baseWeight: 15, detectionMethod: "entropy-gated-pattern", summary: "High-entropy credential pattern matched (masked)" },
  { ruleId: "SEC-WEB-001", area: "Unsafe WebView", severity: "medium", defaultConfidence: "suspected", baseWeight: 8, detectionMethod: "dex-symbol-table", summary: "Security-sensitive WebView configuration or JS bridge referenced" },
  { ruleId: "SEC-NAT-001", area: "Native Library Metadata", severity: "medium", defaultConfidence: "confirmed", baseWeight: 8, detectionMethod: "binary-header", summary: "Missing ASLR/DEP/CFG binary hardening declaration" },
  { ruleId: "SEC-NAT-002", area: "Native Library Metadata", severity: "informational", defaultConfidence: "informational", baseWeight: 0, detectionMethod: "entropy-analysis", summary: "High-entropy binary section (>= 7.4) — possible packing or compression" },
];

function computeBand(score: number): SecurityAssessmentReport["riskScore"]["band"] {
  if (score === 0) return "Minimal";
  if (score < 20) return "Low";
  if (score < 45) return "Moderate";
  if (score < 70) return "Elevated";
  return "High";
}

function calcContribution(severity: SecuritySeverity, confidence: SecurityConfidence): number {
  return Number((SEVERITY_WEIGHTS[severity] * CONFIDENCE_MULTIPLIERS[confidence]).toFixed(1));
}

export function runSecurityAssessment(
  store: XRayStore,
  projectId: string | null = null
): SecurityAssessmentReport {
  const findings: SecurityAssessmentFinding[] = [];
  const add = (
    item: Omit<SecurityAssessmentFinding, "id" | "weightContribution">
  ) => {
    const weightContribution = calcContribution(item.severity, item.confidence);
    findings.push({
      id: `sec_${findings.length + 1}`,
      ...item,
      weightContribution,
    });
  };

  const targetProject = projectId ? store.getProject(projectId) : null;
  const scopeLabel = targetProject ? targetProject.name : "All Workspace Targets";

  // 1. Assess APK analyses
  for (const s of store.listApkAnalyses()) {
    if (projectId && s.projectId !== projectId) continue;
    const apk = store.getApkAnalysis(s.id) as ApkAnalysisResult | null;
    if (!apk) continue;
    const sourceName = apk.app.label || apk.file.name;

    if (apk.app.debuggable === true) {
      add({
        ruleId: "SEC-APK-001",
        area: "Debuggable Builds",
        title: "Application is marked debuggable",
        severity: "high",
        confidence: "confirmed",
        detectionMethod: "manifest-attribute",
        sourceName,
        sourceLocation: "AndroidManifest.xml <application>",
        technicalEvidence: 'android:debuggable="true"',
        explanation: "The compiled AndroidManifest.xml explicitly sets debuggable to true.",
        potentialConsequences: "Allows attaching debuggers, inspecting process memory, and extracting private app data via ADB.",
        remediation: "Set android:debuggable=\"false\" (or omit it) in release build variants.",
      });
    }

    if (apk.structure.suspiciousPaths.length > 0) {
      add({
        ruleId: "SEC-APK-002",
        area: "Insecure App Config",
        title: "Archive contains path-traversal entries (Zip-Slip indicator)",
        severity: "high",
        confidence: "confirmed",
        detectionMethod: "zip-path-audit",
        sourceName,
        sourceLocation: "ZIP Central Directory",
        technicalEvidence: apk.structure.suspiciousPaths.slice(0, 3).join(", "),
        explanation: "One or more archive member paths attempt traversal (../) or contain illegal characters.",
        potentialConsequences: "Unsafe unzip tools could overwrite arbitrary files outside the target directory.",
        remediation: "Sanitize/reject traversal entries before unpacking any archive.",
      });
    }

    if (apk.app.usesCleartextTraffic === true || apk.networkSecurity.baseCleartextPermitted === true) {
      add({
        ruleId: "SEC-APK-003",
        area: "Cleartext Traffic",
        title: "Cleartext HTTP traffic allowed globally",
        severity: "medium",
        confidence: "confirmed",
        detectionMethod: apk.networkSecurity.baseCleartextPermitted === true ? "network-security-config" : "manifest-attribute",
        sourceName,
        sourceLocation: apk.networkSecurity.configPath ?? "AndroidManifest.xml",
        technicalEvidence:
          apk.networkSecurity.baseCleartextPermitted === true
            ? '<base-config cleartextTrafficPermitted="true">'
            : 'android:usesCleartextTraffic="true"',
        explanation: "Plain unencrypted HTTP connections are permitted by the app's network policy.",
        potentialConsequences: "Sensitive payloads or session tokens can be read or modified by on-path network attackers.",
        remediation: "Set usesCleartextTraffic=\"false\" and enforce HTTPS in network_security_config.xml.",
      });
    }

    if (apk.networkSecurity.trustsUserCertificates) {
      add({
        ruleId: "SEC-APK-004",
        area: "Network Configuration",
        title: "User-installed CA certificates trusted in base/domain config",
        severity: "medium",
        confidence: "confirmed",
        detectionMethod: "network-security-config",
        sourceName,
        sourceLocation: apk.networkSecurity.configPath ?? "res/xml/network_security_config.xml",
        technicalEvidence: '<certificates src="user" />',
        explanation: "The app trusts user-added root certificates outside <debug-overrides>.",
        potentialConsequences: "Weakens protection against TLS interception proxies on shared or managed devices.",
        remediation: "Restrict production trust anchors to src=\"system\" only.",
      });
    }

    if (apk.app.allowBackup === true) {
      add({
        ruleId: "SEC-APK-005",
        area: "Backup Exposure",
        title: "Application data backup is enabled",
        severity: "low",
        confidence: "confirmed",
        detectionMethod: "manifest-attribute",
        sourceName,
        sourceLocation: "AndroidManifest.xml <application>",
        technicalEvidence: 'android:allowBackup="true"',
        explanation: "Android backup agents are permitted to archive app data.",
        potentialConsequences: "Local preferences, tokens, or unencrypted databases could be copied out via backup flows.",
        remediation: "Set android:allowBackup=\"false\" or exclude sensitive files via dataExtractionRules.",
      });
    }

    if (apk.app.testOnly === true) {
      add({
        ruleId: "SEC-APK-008",
        area: "Insecure App Config",
        title: "Build marked as testOnly",
        severity: "low",
        confidence: "confirmed",
        detectionMethod: "manifest-attribute",
        sourceName,
        sourceLocation: "AndroidManifest.xml <application>",
        technicalEvidence: 'android:testOnly="true"',
        explanation: "This APK carries the testOnly flag typically set by development builds.",
        potentialConsequences: "Should not ship to production users as it indicates non-release build flags.",
        remediation: "Rebuild release artifact with testOnly disabled.",
      });
    }

    if (apk.signing.schemes.length === 0) {
      add({
        ruleId: "SEC-APK-008",
        area: "Insecure App Config",
        title: "No APK signing certificates detected",
        severity: "medium",
        confidence: "confirmed",
        detectionMethod: "signature-metadata",
        sourceName,
        sourceLocation: "META-INF / APK Signature Block",
        technicalEvidence: "0 v1/v2/v3/v3.1 signers found",
        explanation: "Neither JAR META-INF signatures nor APK Signature Scheme blocks were present.",
        potentialConsequences: "Package integrity and publisher authenticity cannot be verified.",
        remediation: "Sign release APKs with APK Signature Scheme v2/v3.",
      });
    }

    // Exported components
    const allComps = [
      ...apk.components.activities,
      ...apk.components.activityAliases,
      ...apk.components.services,
      ...apk.components.receivers,
      ...apk.components.providers,
    ];
    for (const c of allComps) {
      if (c.securityFlags.includes("exported-no-permission")) {
        const isExplicit = c.exportedSource === "explicit";
        add({
          ruleId: "SEC-APK-006",
          area: "Exported Components",
          title: `Exported ${c.kind} lacks permission guard`,
          severity: c.kind === "provider" || c.kind === "service" ? "medium" : "low",
          confidence: isExplicit ? "confirmed" : "suspected",
          detectionMethod: "manifest-component-audit",
          sourceName,
          sourceLocation: `AndroidManifest.xml -> ${c.name}`,
          technicalEvidence: `${c.kind} ${c.name} exported=${String(c.exported)} (${c.exportedSource}), permission=null`,
          explanation: "This component may be invoked by other apps on the device without enforcing a permission.",
          potentialConsequences: "Other apps could trigger unintended behavior or read exposed component data.",
          remediation: "Set android:exported=\"false\" for internal components or protect with a signature permission.",
        });
      }
    }

    // Dangerous permissions -> Informational only (never claim malware!)
    const dangerousPerms = apk.permissions.filter((p) => p.riskLevel === "dangerous");
    if (dangerousPerms.length > 0) {
      add({
        ruleId: "SEC-APK-007",
        area: "Dangerous Permissions",
        title: `${dangerousPerms.length} sensitive Android permission(s) declared`,
        severity: "informational",
        confidence: "informational",
        detectionMethod: "permission-policy",
        sourceName,
        sourceLocation: "AndroidManifest.xml <uses-permission>",
        technicalEvidence: dangerousPerms.map((p) => p.name.replace("android.permission.", "")).join(", "),
        explanation: "Declaring sensitive permissions does not mean software is malicious — legitimate apps commonly need them.",
        potentialConsequences: "Increases privacy/data surface if granted by users and misused or exposed through bugs.",
        remediation: "Apply least privilege: remove unused permissions and verify runtime permission rationale.",
      });
    }

    // Outdated targetSdkVersion (reliable manifest version data)
    if (apk.app.targetSdkVersion !== null && apk.app.targetSdkVersion < 31) {
      add({
        ruleId: "SEC-DEP-001",
        area: "Outdated Dependencies",
        title: `Older Android targetSdkVersion (${apk.app.targetSdkVersion})`,
        severity: "low",
        confidence: "confirmed",
        detectionMethod: "dependency-version-check",
        sourceName,
        sourceLocation: "AndroidManifest.xml <uses-sdk>",
        technicalEvidence: `targetSdkVersion=${apk.app.targetSdkVersion} (< 31)`,
        explanation: "Targeting below Android 12 (API 31) opts out of stricter platform security defaults.",
        potentialConsequences: "Misses modern protections such as mandatory explicit android:exported rules and storage restrictions.",
        remediation: "Update targetSdkVersion to a currently supported Android API level.",
      });
    }
  }

  // 2. Assess Static Analysis results (weak crypto, hardcoded secrets, WebView)
  for (const s of store.listStaticAnalyses()) {
    if (projectId && s.projectId !== projectId) continue;
    const sta = store.getStaticAnalysis(s.id) as StaticAnalysisResult | null;
    if (!sta) continue;

    for (const wc of sta.cryptoWeakConstants) {
      add({
        ruleId: "SEC-CRY-001",
        area: "Weak Cryptography",
        title: `Weak crypto constant referenced: ${wc.value}`,
        severity: "medium",
        confidence: "suspected",
        detectionMethod: "dex-string-constant",
        sourceName: sta.targetName,
        sourceLocation: wc.location,
        technicalEvidence: `DEX string constant "${wc.value}"`,
        explanation: `${wc.note} Static string presence alone does not prove it is used on sensitive data.`,
        potentialConsequences: "If applied to secrets, passwords, or auth tokens, may weaken confidentiality or integrity.",
        remediation: "Use AES-256-GCM for encryption and SHA-256/SHA-512 or Argon2id for hashing.",
      });
    }

    for (const hit of sta.credentialHits) {
      add({
        ruleId: "SEC-SEC-001",
        area: "Hardcoded Secrets",
        title: `Potential hardcoded credential: ${hit.patternName}`,
        severity: hit.ruleId.includes("private-key") || hit.ruleId.includes("stripe-live") ? "high" : "medium",
        confidence: "suspected",
        detectionMethod: "entropy-gated-pattern",
        sourceName: sta.targetName,
        sourceLocation: hit.location,
        technicalEvidence: `Masked: ${hit.maskedValue} (entropy ${hit.entropy})`,
        explanation: `${hit.note} Cannot determine offline whether the credential is active or revoked.`,
        potentialConsequences: "Active keys shipped inside client binaries can be extracted and abused.",
        remediation: "Revoke/rotate if real, restrict key scope, and store secrets on a secured backend.",
      });
    }

    for (const wv of sta.webviewIndicators) {
      const risky = [
        "addJavascriptInterface",
        "setAllowUniversalAccessFromFileURLs",
        "setAllowFileAccessFromFileURLs",
        "setWebContentsDebuggingEnabled",
      ].includes(wv.methodName);
      if (!risky) continue;
      add({
        ruleId: "SEC-WEB-001",
        area: "Unsafe WebView",
        title: `Sensitive WebView API referenced: ${wv.methodName}`,
        severity: "medium",
        confidence: "suspected",
        detectionMethod: "dex-symbol-table",
        sourceName: sta.targetName,
        sourceLocation: wv.dexPath,
        technicalEvidence: wv.signature,
        explanation: "Presence in the DEX method table indicates potential WebView scripting/debugging configuration; actual runtime arguments are not established statically.",
        potentialConsequences: "If enabled with untrusted URLs, can expose native bridges, local files, or remote debug consoles.",
        remediation: "Restrict WebViews to trusted HTTPS origins, disable file/universal URL access, and disable WebView debugging in release.",
      });
    }
  }

  // 3. Assess Binary Intelligence (hardening flags & high-entropy sections)
  for (const s of store.listBinaryAnalyses()) {
    if (projectId && s.projectId !== projectId) continue;
    const wrapped = store.getBinaryAnalysis(s.id);
    if (!wrapped) continue;
    const bin = wrapped.result as unknown as BinaryAnalysisResult;

    if (bin.format === "pe") {
      const hardeningField = bin.headerFields.find((f) => f.label === "Hardening Flags")?.value ?? "";
      const missing: string[] = [];
      if (!hardeningField.includes("ASLR")) missing.push("ASLR");
      if (!hardeningField.includes("DEP/NX")) missing.push("DEP/NX");
      if (missing.length > 0) {
        add({
          ruleId: "SEC-NAT-001",
          area: "Native Library Metadata",
          title: `PE binary missing hardening flags: ${missing.join(", ")}`,
          severity: "medium",
          confidence: "confirmed",
          detectionMethod: "binary-header",
          sourceName: bin.file.name,
          sourceLocation: "PE Optional Header DllCharacteristics",
          technicalEvidence: `Declared flags: ${hardeningField || "None"}`,
          explanation: "Standard Windows exploit-mitigation flags are not set in the PE header.",
          potentialConsequences: "Makes memory-corruption flaws easier to exploit if any exist in native code.",
          remediation: "Recompile with /DYNAMICBASE (ASLR), /NXCOMPAT (DEP), and /guard:cf (CFG).",
        });
      }
    }

    const highEntSecs = bin.sections.filter((sec) => sec.entropy !== null && sec.entropy >= 7.4 && sec.size >= 16_384);
    if (highEntSecs.length > 0) {
      add({
        ruleId: "SEC-NAT-002",
        area: "Native Library Metadata",
        title: `${highEntSecs.length} high-entropy binary section(s) observed`,
        severity: "informational",
        confidence: "informational",
        detectionMethod: "entropy-analysis",
        sourceName: bin.file.name,
        sourceLocation: highEntSecs.map((x) => x.name).join(", "),
        technicalEvidence: highEntSecs
          .slice(0, 4)
          .map((x) => `${x.name}: ${x.entropy} (${x.size} bytes)`)
          .join(" | "),
        explanation: "High entropy (>= 7.4) indicates compressed resources, embedded media, packers, or encrypted data — not inherently malicious.",
        potentialConsequences: "Obfuscated or packed regions reduce visibility during static inspection.",
        remediation: "Verify whether high-entropy sections correspond to expected compressed assets.",
      });
    }
  }

  // 4. Check outdated reliable Node engine constraints in string intel (no fake CVEs!)
  const intel = buildStringIntelligence(store, { category: "text-constant", limit: 200 });
  for (const item of intel.items) {
    if (projectId && item.projectId !== projectId) continue;
    const nodeVer = /"node":\s*">=?\s*(\d+)\./.exec(item.value);
    if (nodeVer && Number(nodeVer[1]) < 18) {
      add({
        ruleId: "SEC-DEP-001",
        area: "Outdated Dependencies",
        title: `Outdated Node.js engine floor (>= ${nodeVer[1]}.x)`,
        severity: "low",
        confidence: "confirmed",
        detectionMethod: "dependency-version-check",
        sourceName: item.sourceName,
        sourceLocation: item.fileLocation,
        technicalEvidence: item.value.trim(),
        explanation: "Declared Node.js minimum version is below the currently supported LTS baseline (Node 18/20/22+).",
        potentialConsequences: "Running on end-of-life Node.js releases exposes applications to unpatched runtime bugs.",
        remediation: "Raise engines.node to a supported LTS release (20+ / 22+).",
      });
    }
  }

  // Sort by severity then confidence
  const sevRank: Record<SecuritySeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
  const confRank: Record<SecurityConfidence, number> = { confirmed: 0, suspected: 1, informational: 2 };
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity] || confRank[a.confidence] - confRank[b.confidence]);

  const rawWeightedTotal = Number(
    findings.reduce((sum, f) => sum + f.weightContribution, 0).toFixed(1)
  );
  const score = Math.min(100, Math.round(rawWeightedTotal));

  const areaMap = new Map<string, { area: string; count: number; confirmed: number; suspected: number; informational: number }>();
  for (const f of findings) {
    const cur = areaMap.get(f.area) ?? { area: f.area, count: 0, confirmed: 0, suspected: 0, informational: 0 };
    cur.count++;
    cur[f.confidence]++;
    areaMap.set(f.area, cur);
  }

  return {
    schemaVersion: "project-xray.security-assessment.v1",
    generatedAt: new Date().toISOString(),
    scope: { kind: projectId ? "project" : "workspace", projectId, label: scopeLabel },
    riskScore: {
      score,
      maxScore: 100,
      band: computeBand(score),
      rawWeightedTotal,
      formula: "min(100, round(sum(severityWeight * confidenceMultiplier)))",
      severityWeights: SEVERITY_WEIGHTS,
      confidenceMultipliers: CONFIDENCE_MULTIPLIERS,
      disclaimer:
        "This score summarizes static rule matches only. It does NOT classify software as malicious and does NOT guarantee that an application is secure.",
    },
    counts: {
      total: findings.length,
      confirmed: findings.filter((f) => f.confidence === "confirmed").length,
      suspected: findings.filter((f) => f.confidence === "suspected").length,
      informational: findings.filter((f) => f.confidence === "informational").length,
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
      info: findings.filter((f) => f.severity === "informational").length,
    },
    byArea: [...areaMap.values()].sort((a, b) => b.count - a.count),
    findings,
    ruleCatalog: RULE_CATALOG,
    limitations: [
      "Rule-based static evaluation only — runtime exploitability, backend security controls, and business logic flaws are outside static scope.",
      "Heuristic ('suspected') indicators receive a 0.5x confidence multiplier and require manual analyst confirmation.",
      "Suspicious permissions and high-entropy sections are reported strictly as 'informational' observations (0 risk points) to avoid false malware labeling.",
    ],
  };
}
