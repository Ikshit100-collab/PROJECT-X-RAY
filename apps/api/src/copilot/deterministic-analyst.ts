import type { CopilotCitation, CopilotMessageMetadata } from "../types.js";
import type { AssembledCopilotContext } from "./context-builder.js";

export type CopilotIntent =
  | "manifest"
  | "dex_binary"
  | "permissions"
  | "libraries"
  | "security"
  | "compare"
  | "api_usage"
  | "evidence"
  | "summary"
  | "general";

export function classifyCopilotIntent(question: string, hasComparison: boolean): CopilotIntent {
  const q = question.toLowerCase();
  if (/(compar|diff|between|versus|\bvs\b|new version|upgrade|changed)/.test(q)) return "compare";
  if (/(manifest|exported|debuggable|allowbackup|cleartext|network security|intent filter|activity|service|receiver|provider|minsdk|targetsdk)/.test(q)) {
    return "manifest";
  }
  if (/(permission|dangerous|uses-permission|camera|location|sms|contacts|storage)/.test(q)) return "permissions";
  if (/(librar|dependenc|\.so\b|dll|dylib|native|abi|toolchain|import)/.test(q)) return "libraries";
  if (/(api usage|reflection|crypto|cipher|webview|dynamic load|dexclassloader|ssl|tls|network call|url|domain)/.test(q)) {
    return "api_usage";
  }
  if (/(dex|binary|elf|pe\b|mach-o|macho|section|segment|symbol|relocation|header|entropy|packed|encrypt|obfuscat|class|method|field)/.test(q)) {
    return "dex_binary";
  }
  if (/(security|finding|risk|vuln|score|secret|credential|hardcoded|remediat|audit|severity|critical|high)/.test(q)) {
    return "security";
  }
  if (/(evidence|ev_|offset|string|artifact|sha|hash|certificate|signing)/.test(q)) return "evidence";
  if (/(summar|overview|brief|executive|report|recap|tell me about|what is this)/.test(q)) return "summary";
  return hasComparison ? "compare" : "general";
}

export interface DeterministicAnswer {
  content: string;
  citedEvidenceIds: string[];
  citations: CopilotCitation[];
  metadata: CopilotMessageMetadata;
}

export function runDeterministicAnalyst(
  ctx: AssembledCopilotContext,
  question: string,
  fallbackReason?: string | null
): DeterministicAnswer {
  const intent = classifyCopilotIntent(question, Boolean(ctx.comparison));
  const cited = new Set<string>();
  const citations: CopilotCitation[] = [];
  const cite = (evidenceId: string, label: string, location: string, kind: CopilotCitation["kind"]) => {
    if (!evidenceId) return;
    if (!cited.has(evidenceId)) {
      cited.add(evidenceId);
      citations.push({ evidenceId, label, location, kind });
    }
  };

  let factsCount = 0;
  let hypothesesCount = 0;
  let unknownsCount = 0;

  const lines: string[] = [];
  const targetLabel = ctx.project ? `**${ctx.project.name}** (\`${ctx.project.targetType}\`)` : "**Workspace Overview**";

  lines.push(`### X-RAY COPILOT — Evidence-Grounded Analysis (${targetLabel})`);
  if (fallbackReason) {
    lines.push(`> **Fallback notice:** ${fallbackReason}`);
  }
  lines.push(
    `*Mode: Offline Evidence Analyst · Scope: Static-only (software was NOT executed or dynamically tested).*`
  );
  lines.push("");

  if (!ctx.summary.hasEvidence) {
    unknownsCount++;
    lines.push(`#### Insufficient Evidence`);
    lines.push(
      `No analyzed APK, DEX, binary, REA Evidence, or comparison records were found in this scope. I will not fabricate findings.`
    );
    lines.push(`- **Next step:** Upload or analyze an authorized file via **New Investigation**, **APK Intelligence**, **Binary Explorer**, or **Comparisons**, then ask again.`);
    return {
      content: lines.join("\n"),
      citedEvidenceIds: [],
      citations: [],
      metadata: {
        providerUsed: "deterministic",
        modelUsed: "evidence-rules-v2",
        analysisScope: "static-only",
        executedTarget: false,
        factsCount,
        hypothesesCount,
        unknownsCount,
        comparisonId: ctx.comparison?.id ?? null,
        fallbackReason: fallbackReason ?? null,
        intent,
        citations: [],
      },
    };
  }

  const facts: string[] = [];
  const hypotheses: string[] = [];
  const gaps: string[] = [];

  const apk = ctx.apkAnalyses[0] ?? null;
  const sta = ctx.staticAnalyses[0] ?? null;
  const bin = ctx.binaryAnalyses[0] ?? null;
  const sec = ctx.securityAssessment;

  // --- MANIFEST ---
  if (intent === "manifest" || intent === "summary" || intent === "general") {
    if (apk) {
      cite(apk.id, `APK Analysis (${apk.file.name})`, "AndroidManifest.xml", "apk");
      facts.push(
        `**Package & SDK** (\`AndroidManifest.xml\`, \`${apk.id}\`): \`${apk.app.packageName ?? "unknown"}\` v\`${apk.app.versionName ?? "?"}\` (code \`${apk.app.versionCode ?? "?"}\`), minSdk=\`${apk.app.minSdkVersion ?? "?"}\`, targetSdk=\`${apk.app.targetSdkVersion ?? "?"}\`.`
      );
      facts.push(
        `**Manifest Security Flags** (\`AndroidManifest.xml\`): debuggable=\`${String(apk.app.debuggable)}\`, allowBackup=\`${String(apk.app.allowBackup)}\`, usesCleartextTraffic=\`${String(apk.app.usesCleartextTraffic)}\`, networkSecurityConfig=\`${apk.app.networkSecurityConfigRef ?? "none"}\`.`
      );
      facts.push(
        `**Components** (\`AndroidManifest.xml\`): ${apk.components.totals.all} total, **${apk.components.totals.exported} exported** (${apk.components.totals.exportedWithoutPermission} without an explicit permission guard).`
      );
      const exported = [
        ...apk.components.activities,
        ...apk.components.services,
        ...apk.components.receivers,
        ...apk.components.providers,
      ].filter((c) => c.exported === true);
      if (exported.length > 0 && intent === "manifest") {
        for (const c of exported.slice(0, 8)) {
          facts.push(
            `  - Exported **${c.kind}** \`${c.name}\` (source: \`${c.exportedSource}\`, permission: \`${c.permission ?? "none"}\`${c.securityFlags.length ? `, flags: ${c.securityFlags.join(", ")}` : ""}).`
          );
        }
      }
      if (apk.networkSecurity.present) {
        facts.push(
          `**Network Security Config** (\`${apk.networkSecurity.configPath ?? "res/xml/..."}\`): baseCleartextPermitted=\`${String(apk.networkSecurity.baseCleartextPermitted)}\`, trustsUserCerts=\`${String(apk.networkSecurity.trustsUserCertificates)}\`, debugOverrides=\`${String(apk.networkSecurity.debugOverridesPresent)}\`.`
        );
      }
      if (apk.app.debuggable === true) {
        hypotheses.push(
          `**Hypothesis (from manifest flag):** If this APK is intended for production rather than QA, \`android:debuggable="true"\` could allow JDWP attachment and runtime inspection on rooted or debug-enabled devices.`
        );
      }
      if (apk.components.totals.exportedWithoutPermission > 0) {
        hypotheses.push(
          `**Hypothesis (attack surface):** Exported components without explicit permissions may be reachable by other apps on the device; verify whether each validates incoming Intents/URIs in code (not verifiable from manifest alone).`
        );
      }
      if (apk.app.targetSdkVersion !== null && apk.app.targetSdkVersion < 28) {
        hypotheses.push(
          `**Hypothesis (legacy SDK behavior):** \`targetSdkVersion=${apk.app.targetSdkVersion}\` defaults to permitting cleartext HTTP traffic on Android unless explicitly restricted.`
        );
      }
    } else if (intent === "manifest") {
      gaps.push("No parsed `AndroidManifest.xml` exists in this investigation scope. Upload an `.apk` in **APK Intelligence** to inspect manifest flags, components, and network security config.");
    }
  }

  // --- PERMISSIONS ---
  if (intent === "permissions" || intent === "summary") {
    if (apk) {
      cite(apk.id, `APK Permissions (${apk.file.name})`, "AndroidManifest.xml", "apk");
      const dangerous = apk.permissions.filter((p) => p.riskLevel === "dangerous");
      const sig = apk.permissions.filter((p) => p.riskLevel === "signature");
      facts.push(
        `**Declared Permissions** (\`AndroidManifest.xml\`): ${apk.permissions.length} total (**${dangerous.length} dangerous**, ${sig.length} signature, ${apk.permissions.length - dangerous.length - sig.length} normal/other).`
      );
      if (intent === "permissions") {
        for (const p of dangerous.slice(0, 12)) {
          facts.push(`  - \`${p.name}\` (\`${p.riskLevel}\`) — ${p.description}`);
        }
        if (dangerous.length === 0 && apk.permissions.length > 0) {
          facts.push(`  - Sample declared: ${apk.permissions.slice(0, 10).map((p) => `\`${p.name}\``).join(", ")}.`);
        }
      }
      if (sta?.permissionCombinations.length) {
        cite(sta.id, `Static Analysis (${sta.targetName})`, "AndroidManifest.xml + DEX", "dex");
        for (const combo of sta.permissionCombinations.slice(0, 5)) {
          hypotheses.push(
            `**Permission Combination (\`${combo.severity.toUpperCase()}\`, heuristic):** **${combo.name}** (${combo.permissions.join(" + ")}) — ${combo.explanation} *Note: permissions alone do NOT classify an app as malicious.*`
          );
        }
      } else if (dangerous.length > 0) {
        hypotheses.push(
          `**Interpretation:** Dangerous permissions increase potential privacy/security impact if misused, but are legitimate for many apps. Verify actual call sites before drawing conclusions.`
        );
      }
    } else if (intent === "permissions") {
      gaps.push("No APK manifest permissions were found for this investigation. String-only matches cannot confirm declared permissions.");
    }
  }

  // --- DEX & BINARY METADATA ---
  if (intent === "dex_binary" || intent === "summary" || intent === "general") {
    if (sta) {
      cite(sta.id, `DEX Static Analysis (${sta.targetName})`, sta.dexFiles[0]?.path ?? "classes.dex", "dex");
      facts.push(
        `**DEX Metadata** (\`${sta.id}\`): ${sta.dexFiles.length} DEX file(s), **${sta.classesTotal} classes**, **${sta.methodsTotal} methods**, **${sta.fieldsTotal} fields**.`
      );
      for (const d of sta.dexFiles.slice(0, 4)) {
        facts.push(`  - \`${d.path}\` · DEX v\`${d.version}\` · ${d.sizeBytes.toLocaleString()} bytes · ${d.classDefCount} classDefs · ${d.methodCount} methods · endian \`${d.endianTag}\`.`);
      }
      const obfCount = sta.classes.filter((c) => c.isObfuscatedNameHint).length;
      if (obfCount > 0) {
        hypotheses.push(
          `**Obfuscation Indicator (heuristic):** ${obfCount} sampled class name(s) look shortened/obfuscated. This may reflect standard R8/ProGuard shrinking rather than deliberate evasion.`
        );
      }
    }
    if (bin) {
      cite(bin.id, `Binary Analysis (${bin.file.name})`, bin.file.name, "binary");
      facts.push(
        `**Binary Header** (\`${bin.file.name}\`, \`${bin.id}\`): format=\`${bin.format.toUpperCase()}\`, arch=\`${bin.architecture}\`, ${bin.bits ?? "?"}-bit, endian=\`${bin.endianness ?? "?"}\`, entry=\`${bin.entryPoint ?? "n/a"}\`, overall entropy=\`${bin.entropy.overall}\`.`
      );
      facts.push(
        `**Sections & Symbols**: ${bin.sections.length} sections, ${bin.segments.length} segments, ${bin.symbolsTotal} symbols, ${bin.dependencies.length} dynamic dependencies, ${bin.exports.length} exports, ${bin.relocationsTotal} relocations.`
      );
      const highEntSections = bin.sections.filter((s) => (s.entropy ?? 0) >= 7.2);
      if (highEntSections.length > 0) {
        hypotheses.push(
          `**High-Entropy Section Indicator (heuristic):** ${highEntSections.map((s) => `\`${s.name}\` (${s.entropy})`).join(", ")} exceed 7.2 bits/byte. This commonly indicates compressed assets, embedded data, or packed/encrypted code — confirm statically via section type/disassembly before assuming packing.`
        );
      }
      if (bin.entropy.overall >= 7.2) {
        hypotheses.push(`**Overall Entropy Notice:** Whole-file entropy \`${bin.entropy.overall}\` is high (compressed or encrypted payload possible).`);
      }
    }
    const entropyEv = ctx.evidence.find((e) => e.operation === "inspect_byte_entropy");
    if (entropyEv && (intent === "dex_binary" || intent === "general" || intent === "summary")) {
      cite(entropyEv.evidenceId, "REA Byte Entropy", ctx.artifacts[0]?.name ?? "artifact", "evidence");
      facts.push(
        `**REA Entropy Evidence** (\`${entropyEv.evidenceId}\`): overall file entropy=\`${String(entropyEv.summary.file_entropy ?? "unknown")}\`, notable runs=\`${String(entropyEv.summary.runs_count ?? 0)}\`.`
      );
    }
    if (!sta && !bin && !entropyEv && intent === "dex_binary") {
      gaps.push("No DEX or binary metadata exists in this investigation scope. Upload an `.apk`, `.elf`, `.exe`/`.dll`, or Mach-O file to inspect headers, sections, symbols, and DEX tables.");
    }
  }

  // --- LIBRARIES & DEPENDENCIES ---
  if (intent === "libraries" || intent === "summary") {
    if (apk && apk.structure.nativeAbis.length > 0) {
      cite(apk.id, `APK Native Libraries (${apk.file.name})`, "lib/", "apk");
      const libList = Object.entries(apk.structure.nativeLibs)
        .map(([abi, libs]) => `${abi}: ${libs.length} file(s) (${libs.slice(0, 4).map((l) => `\`${l.name}\``).join(", ")})`)
        .join("; ");
      facts.push(`**Bundled Native Libraries** (\`lib/\` inside \`${apk.file.name}\`): ${libList}.`);
    }
    if (bin && bin.dependencies.length > 0) {
      cite(bin.id, `Binary Dependencies (${bin.file.name})`, bin.file.name, "binary");
      facts.push(
        `**Dynamic Dependencies** (\`${bin.file.name}\`, \`${bin.dependencies.length}\` total): ${bin.dependencies.slice(0, 14).map((d) => `\`${d}\``).join(", ")}.`
      );
      if (bin.imports.length > 0 && intent === "libraries") {
        for (const imp of bin.imports.slice(0, 8)) {
          facts.push(`  - \`${imp.library}\`: ${imp.functionCount} imported function(s)${imp.delayLoad ? " (delay-load)" : ""}${imp.symbols.length ? ` (e.g. ${imp.symbols.slice(0, 4).map((s) => `\`${s}\``).join(", ")})` : ""}.`);
        }
      }
    }
    if (ctx.allLibrariesSample.length > 0 && (intent === "libraries" || (!apk && !bin))) {
      for (const lib of ctx.allLibrariesSample.slice(0, 8)) {
        cite(lib.evidenceId, `Library (${lib.name})`, lib.projectName, "evidence");
      }
      facts.push(
        `**Indexed Library / Toolchain References** (${ctx.allLibrariesSample.length} shown): ${ctx.allLibrariesSample.slice(0, 10).map((l) => `\`${l.name}\` [${l.kind}]`).join(", ")}.`
      );
    }
    if (intent === "libraries" && !bin?.dependencies.length && !apk?.structure.nativeAbis.length && ctx.allLibrariesSample.length === 0) {
      gaps.push("No native libraries, DLL dependencies, or import declarations were detected in current evidence.");
    }
  }

  // --- API USAGE ---
  if (intent === "api_usage" || intent === "summary") {
    if (sta) {
      cite(sta.id, `DEX API Usage (${sta.targetName})`, "classes.dex", "dex");
      const hasAny =
        sta.reflectionIndicators.length ||
        sta.cryptoUsage.length ||
        sta.webviewIndicators.length ||
        sta.apiUsage.length ||
        sta.urls.length;
      if (hasAny) {
        facts.push(
          `**API Indicators** (\`${sta.id}\`): ${sta.apiUsage.length} API hits, ${sta.reflectionIndicators.length} reflection, ${sta.cryptoUsage.length} cryptography, ${sta.webviewIndicators.length} WebView, ${sta.urls.length} embedded URLs (${sta.uniqueDomains.length} unique domains).`
        );
        if (intent === "api_usage") {
          for (const u of sta.reflectionIndicators.slice(0, 4)) {
            facts.push(`  - [Reflection] \`${u.className}.${u.methodName}\` (\`${u.dexPath}\`) — ${u.note}`);
          }
          for (const u of sta.cryptoUsage.slice(0, 4)) {
            facts.push(`  - [Crypto] \`${u.className}.${u.methodName}\` (\`${u.dexPath}\`) — ${u.note}`);
          }
          for (const u of sta.webviewIndicators.slice(0, 4)) {
            facts.push(`  - [WebView] \`${u.className}.${u.methodName}\` (\`${u.dexPath}\`) — ${u.note}`);
          }
          for (const c of sta.cryptoWeakConstants.slice(0, 4)) {
            hypotheses.push(`**Weak Crypto Constant Indicator (heuristic):** \`${c.value}\` at \`${c.location}\` — ${c.note}`);
          }
          if (sta.uniqueDomains.length > 0) {
            facts.push(`  - Extracted Domains (NOT contacted): ${sta.uniqueDomains.slice(0, 10).map((d) => `\`${d}\``).join(", ")}.`);
          }
        }
      }
      if (sta.reflectionIndicators.length > 0) {
        hypotheses.push(
          `**Hypothesis (reflection):** Reflection indicators show dynamic API lookup capability, but static DEX metadata alone cannot prove what target class/method is invoked at runtime.`
        );
      }
    } else if (intent === "api_usage") {
      gaps.push("No DEX API usage scan is available in this scope. Full Java/Kotlin call-site tracing requires analyzing an APK and (optionally) JADX decompilation.");
    }
  }

  // --- SECURITY FINDINGS ---
  if (intent === "security" || intent === "summary" || intent === "general") {
    if (sec) {
      facts.push(
        `**Security Risk Score**: **${sec.riskScore.score}/${sec.riskScore.maxScore} (${sec.riskScore.band})** — formula: \`${sec.riskScore.formula}\`. Confirmed=${sec.counts.confirmed}, Suspected=${sec.counts.suspected}, Informational=${sec.counts.informational}.`
      );
      if (sec.findings.length > 0) {
        const limit = intent === "security" ? 10 : 5;
        for (const f of sec.findings.slice(0, limit)) {
          const refId =
            (apk && f.sourceLocation.toLowerCase().includes("manifest") ? apk.id : null) ||
            (sta && f.sourceLocation.toLowerCase().includes("dex") ? sta.id : null) ||
            (bin && (f.sourceLocation.toLowerCase().includes("pe ") || f.sourceLocation.toLowerCase().includes("elf")) ? bin.id : null) ||
            apk?.id ||
            sta?.id ||
            bin?.id ||
            ctx.evidence[0]?.evidenceId ||
            "";
          if (refId) {
            cite(refId, f.title, f.sourceLocation, refId.startsWith("apk_") ? "apk" : refId.startsWith("sta_") ? "dex" : refId.startsWith("bin_") ? "binary" : "finding");
          }
          facts.push(
            `  - **[${f.severity.toUpperCase()} / ${f.confidence}] ${f.title}** (\`${f.ruleId}\` @ \`${f.sourceLocation}\`) — Remediation: ${f.remediation}`
          );
          if (f.confidence === "suspected") {
            hypotheses.push(`\`${f.ruleId}\` at \`${f.sourceLocation}\` is a **suspected/heuristic** indicator — manually verify before treating as a confirmed vulnerability.`);
          }
        }
      } else {
        facts.push(`  - No rule-based security findings triggered in current static scope. *This does NOT prove the software is free of vulnerabilities.*`);
      }
    }
    if (ctx.findings.length > 0) {
      for (const f of ctx.findings.slice(0, 6)) {
        cite(f.evidenceId, f.title, f.location || "artifact", "finding");
        if (intent === "security") {
          facts.push(`  - [Ledger \`${f.severity.toUpperCase()}\`] **${f.title}** (\`${f.ruleId}\`, \`${f.location || "artifact"}\`) — ${f.observation} [${f.evidenceId}]`);
        }
      }
    }
  }

  // --- COMPARISON ---
  if (intent === "compare") {
    if (ctx.comparison) {
      const c = ctx.comparison;
      cite(c.id, `Comparison (${c.left.name} vs ${c.right.name})`, `${c.left.name} ↔ ${c.right.name}`, "comparison");
      facts.push(
        `**Comparison Record** (\`${c.id}\`, kind=\`${c.kind}\`): \`${c.left.name}\` (\`${c.left.sha256.slice(0, 12)}…\`) vs \`${c.right.name}\` (\`${c.right.sha256.slice(0, 12)}…\`).`
      );
      facts.push(
        `**Diff Summary**: Added=${c.summary.addedTotal}, Removed=${c.summary.removedTotal}, Modified=${c.summary.modifiedTotal}, Unchanged=${c.summary.unchangedTotal}, IdenticalBytes=\`${String(c.identicalBytes)}\`.`
      );
      if (c.summary.newDangerousPermissions.length > 0) {
        facts.push(`  - **[HIGHLIGHT] Newly Added Dangerous Permissions**: ${c.summary.newDangerousPermissions.map((p) => `\`${p}\``).join(", ")}.`);
      }
      if (c.summary.changedExportedComponents.length > 0) {
        facts.push(`  - **[HIGHLIGHT] Changed Exported Components**: ${c.summary.changedExportedComponents.slice(0, 8).map((p) => `\`${p}\``).join(", ")}.`);
      }
      if (c.summary.newSecurityFindings.length > 0) {
        facts.push(`  - **[HIGHLIGHT] Newly Detected Security Findings**: ${c.summary.newSecurityFindings.slice(0, 8).map((p) => `\`${p}\``).join(", ")}.`);
      }
      if (c.summary.certificateChanged) {
        facts.push(`  - **[HIGHLIGHT] Signing Certificate Changed** between the two builds.`);
      }
      for (const m of [...c.metadata, ...c.manifestConfig].filter((d) => d.status === "modified").slice(0, 8)) {
        facts.push(`  - Field \`${m.field}\`: \`${m.before}\` → \`${m.after}\`.`);
      }
      if (c.permissions.added.length > 0) {
        facts.push(`  - Permissions added (${c.permissions.added.length}): ${c.permissions.added.slice(0, 8).map((x) => `\`${x}\``).join(", ")}.`);
      }
      if (c.dependencies && (c.dependencies.added.length > 0 || c.dependencies.removed.length > 0)) {
        facts.push(`  - Dependencies added: ${c.dependencies.added.slice(0, 6).join(", ") || "none"} | removed: ${c.dependencies.removed.slice(0, 6).join(", ") || "none"}.`);
      }
      hypotheses.push(
        `**Review Note:** Newly added permissions, exported components, or security findings warrant prioritized code review. File diff alone cannot prove whether a change is intentional or defective.`
      );
    } else {
      gaps.push(
        ctx.summary.counts.comparisonsAvailable > 0
          ? `Select a saved comparison from the dropdown above (${ctx.summary.counts.comparisonsAvailable} available) so I can cite exact version diffs.`
          : "No software comparisons exist yet. Upload two APK or binary versions in **Comparisons** to generate a real diff."
      );
    }
  }

  // --- EVIDENCE / STRINGS / ARTIFACTS ---
  if (intent === "evidence" || (intent === "general" && ctx.evidence.length > 0)) {
    if (ctx.artifacts[0]) {
      facts.push(
        `**Primary Artifact**: \`${ctx.artifacts[0].name}\` (${ctx.artifacts[0].sizeBytes.toLocaleString()} bytes, SHA-256 \`${ctx.artifacts[0].sha256}\`).`
      );
    }
    for (const ev of ctx.evidence.slice(0, 6)) {
      cite(ev.evidenceId, ev.operation, ctx.artifacts[0]?.name ?? ev.operation, "evidence");
      facts.push(
        `  - \`${ev.evidenceId}\` · \`${ev.operation}\` · provider=\`${ev.providerName ?? ev.providerId ?? "REA"}\` · confidence=\`${ev.confidence ?? "observed"}\`.`
      );
    }
    const strEv = ctx.evidence.find((e) => e.operation === "inspect_file_strings");
    if (strEv && intent === "evidence") {
      const sample = Array.isArray(strEv.summary.sample_strings)
        ? (strEv.summary.sample_strings as Array<Record<string, unknown>>).slice(0, 6)
        : [];
      if (sample.length > 0) {
        facts.push(`  - Strings sample (\`${strEv.evidenceId}\`): ${sample.map((s) => `\`@${String(s.offset ?? 0)}: ${String(s.value ?? "").slice(0, 60)}\``).join(", ")}.`);
      }
    }
  }

  // Always attach open unknowns & static-only limitations
  const openUnknowns = ctx.unknowns.filter((u) => u.status === "open");
  for (const u of openUnknowns.slice(0, 5)) {
    gaps.push(`${u.description}${u.reason ? ` *(${u.reason})*` : ""}`);
  }
  gaps.push(
    "Static analysis only: this software was **not installed, executed, or dynamically instrumented**, and extracted URLs/domains were **never contacted**."
  );
  if (apk && !sta) {
    gaps.push("Advanced DEX static analysis has not been run yet for this APK.");
  }
  if (ctx.evidence.some((e) => e.limitations.length > 0)) {
    const lims = [...new Set(ctx.evidence.flatMap((e) => e.limitations))].slice(0, 3);
    for (const l of lims) gaps.push(`Engine limitation: ${l}`);
  }

  factsCount = facts.length;
  hypothesesCount = hypotheses.length;
  unknownsCount = gaps.length;

  if (facts.length > 0) {
    lines.push(`#### 1. Observed Facts (Directly Extracted)`);
    for (const f of facts) lines.push(f.startsWith("  -") ? f : `- ${f}`);
    lines.push("");
  }

  if (hypotheses.length > 0) {
    lines.push(`#### 2. Analytical Hypotheses (Inferred / Heuristic)`);
    for (const h of hypotheses) lines.push(`- ${h}`);
    lines.push("");
  }

  lines.push(`#### 3. Evidence Gaps & Limitations`);
  for (const g of gaps) lines.push(`- ${g}`);
  lines.push("");

  lines.push(
    `*Configure Gemini, OpenAI/Ollama, or Anthropic in **Settings → X-RAY COPILOT Providers** for free-form conversational synthesis grounded in this exact Evidence packet.*`
  );

  return {
    content: lines.join("\n"),
    citedEvidenceIds: [...cited],
    citations,
    metadata: {
      providerUsed: "deterministic",
      modelUsed: "evidence-rules-v2",
      analysisScope: "static-only",
      executedTarget: false,
      factsCount,
      hypothesesCount,
      unknownsCount,
      comparisonId: ctx.comparison?.id ?? null,
      fallbackReason: fallbackReason ?? null,
      intent,
      citations,
    },
  };
}
