import { createHash } from "node:crypto";
import type { ApkAnalysisResult } from "../apk/types.js";
import type { BinaryAnalysisResult } from "../binary/types.js";
import type { SoftwareComparisonResult } from "../compare/compare-engine.js";
import { runSecurityAssessment } from "../security/security-engine.js";
import type { StaticAnalysisResult } from "../static/types.js";
import type { XRayStore } from "../store.js";
import { buildPdfBuffer, type PdfLine } from "./pdf-writer.js";

export type ReportType =
  | "executive"
  | "apk"
  | "static"
  | "security"
  | "binary"
  | "libraries"
  | "comparison"
  | "technical";

export interface ReportSection {
  title: string;
  items: Array<{
    label: string;
    value: string;
    badge?: string;
    evidenceId?: string | null;
  }>;
  emptyNote?: string;
}

export interface GeneratedReport {
  schemaVersion: "project-xray.report.v2";
  reportId: string;
  reproducibleDigest: string;
  reportType: ReportType;
  title: string;
  generatedAt: string;
  scopeLabel: string;
  fileInfo: {
    name: string;
    sha256: string | null;
    sizeBytes: number | null;
    targetType: string | null;
  };
  riskSummary: {
    score: number;
    band: string;
    confirmed: number;
    suspected: number;
    informational: number;
  };
  sections: ReportSection[];
  limitations: string[];
  disclaimer: string;
}

const REPORT_TITLES: Record<ReportType, string> = {
  executive: "Executive Summary Report",
  apk: "Complete APK Analysis Report",
  static: "Static Analysis Report",
  security: "Security Assessment Report",
  binary: "Binary Intelligence Report",
  libraries: "Library Inventory Report",
  comparison: "File Comparison Report",
  technical: "Complete Technical Investigation Report",
};

export function generateReport(
  store: XRayStore,
  reportType: ReportType,
  options: { projectId?: string | null; comparisonId?: string | null } = {}
): GeneratedReport {
  const projectId = options.projectId || null;
  const project = projectId ? store.getProject(projectId) : null;
  const artifacts = project ? store.listArtifactsByProject(project.id) : [];
  const primaryArtifact = artifacts[0] ?? null;

  const sec = runSecurityAssessment(store, projectId);
  const apkSummaries = store.listApkAnalyses().filter((a) => !projectId || a.projectId === projectId);
  const staticSummaries = store.listStaticAnalyses().filter((s) => !projectId || s.projectId === projectId);
  const binSummaries = store.listBinaryAnalyses().filter((b) => !projectId || b.projectId === projectId);
  const libraries = store.listAllLibraryIntelligence().filter((l) => !projectId || l.projectId === projectId);
  const evidence = projectId ? store.listEvidenceByProject(projectId) : [];

  const apkFull = apkSummaries[0] ? (store.getApkAnalysis(apkSummaries[0].id) as ApkAnalysisResult | null) : null;
  const staFull = staticSummaries[0] ? (store.getStaticAnalysis(staticSummaries[0].id) as StaticAnalysisResult | null) : null;
  const binFull = binSummaries[0] ? (store.getBinaryAnalysis(binSummaries[0].id)?.result as unknown as BinaryAnalysisResult | null) : null;

  const cmpFull = options.comparisonId
    ? (store.getComparison(options.comparisonId) as SoftwareComparisonResult | null)
    : (() => {
        const latest = store.listComparisons()[0];
        return latest ? (store.getComparison(latest.id) as SoftwareComparisonResult | null) : null;
      })();

  const sections: ReportSection[] = [];
  const limitations: string[] = [
    "All findings are derived strictly from real offline static analysis Evidence.",
    "Heuristic/suspected items are never presented as confirmed vulnerabilities.",
    "Missing external providers or unexamined code paths are explicitly noted.",
  ];

  // Always include File & Hash Identity
  const fileName =
    reportType === "comparison" && cmpFull
      ? `${cmpFull.left.name} vs ${cmpFull.right.name}`
      : project?.name ?? binFull?.file.name ?? apkFull?.file.name ?? "Workspace Aggregate";
  const fileSha256 = project?.primarySha256 ?? binFull?.file.sha256 ?? apkFull?.file.sha256 ?? null;

  sections.push({
    title: "Investigation & File Identity",
    items: [
      { label: "Scope", value: project ? project.name : "Entire Lab Workspace" },
      { label: "Target Name", value: fileName },
      { label: "Target Type", value: project?.targetType ?? binFull?.format ?? apkFull?.file.name ?? "multi-target" },
      { label: "SHA-256", value: fileSha256 ?? "Not recorded" },
      { label: "Size", value: primaryArtifact ? `${primaryArtifact.sizeBytes} bytes` : binFull ? `${binFull.file.sizeBytes} bytes` : "—" },
      { label: "Risk Score", value: `${sec.riskScore.score} / 100 (${sec.riskScore.band})` },
    ],
  });

  if (reportType === "executive" || reportType === "technical") {
    sections.push({
      title: "Risk Assessment Summary",
      items: [
        { label: "Weighted Risk Score", value: `${sec.riskScore.score} / 100 (${sec.riskScore.band})` },
        { label: "Formula", value: sec.riskScore.formula },
        { label: "Confirmed Findings", value: String(sec.counts.confirmed), badge: "CONFIRMED" },
        { label: "Suspected Issues", value: String(sec.counts.suspected), badge: "HEURISTIC" },
        { label: "Informational Notes", value: String(sec.counts.informational), badge: "INFO" },
      ],
    });
  }

  if ((reportType === "apk" || reportType === "technical") && apkFull) {
    sections.push({
      title: "Application Metadata (APK)",
      items: [
        { label: "Application Label", value: apkFull.app.label ?? "—" },
        { label: "Package ID", value: apkFull.app.packageName ?? "—" },
        { label: "Version", value: `${apkFull.app.versionName ?? "—"} (code ${apkFull.app.versionCode ?? "—"})` },
        { label: "SDK Levels", value: `min=${apkFull.app.minSdkVersion ?? "—"} target=${apkFull.app.targetSdkVersion ?? "—"} compile=${apkFull.app.compileSdkVersion ?? "—"}` },
        { label: "Debuggable", value: String(apkFull.app.debuggable ?? "unset") },
        { label: "Allow Backup", value: String(apkFull.app.allowBackup ?? "unset") },
        { label: "Cleartext Traffic", value: String(apkFull.app.usesCleartextTraffic ?? "unset") },
        { label: "Signing Schemes", value: apkFull.signing.schemes.join(", ") || "None detected" },
      ],
    });
    sections.push({
      title: "Declared Permissions",
      items: apkFull.permissions.map((p) => ({
        label: p.name,
        value: p.description,
        badge: p.riskLevel.toUpperCase(),
        evidenceId: apkFull.id,
      })),
      emptyNote: "No declared permissions found in AndroidManifest.xml.",
    });
    const allComps = [
      ...apkFull.components.activities,
      ...apkFull.components.services,
      ...apkFull.components.receivers,
      ...apkFull.components.providers,
    ];
    sections.push({
      title: "Extracted Components",
      items: allComps.map((c) => ({
        label: `[${c.kind}] ${c.name}`,
        value: `exported=${String(c.exported)} (${c.exportedSource}), permission=${c.permission ?? "none"}`,
        badge: c.exported ? "EXPORTED" : "INTERNAL",
        evidenceId: apkFull.id,
      })),
      emptyNote: "No components declared.",
    });
  } else if (reportType === "apk") {
    sections.push({ title: "Application Metadata (APK)", items: [], emptyNote: "No APK analysis data recorded for this scope." });
  }

  if ((reportType === "static" || reportType === "technical") && staFull) {
    sections.push({
      title: "DEX & Static Analysis Inventory",
      items: [
        { label: "DEX Files", value: staFull.dexFiles.map((d) => `${d.path} (v${d.version})`).join(", ") || "None" },
        { label: "Classes / Methods / Fields", value: `${staFull.classesTotal} / ${staFull.methodsTotal} / ${staFull.fieldsTotal}` },
        { label: "Reflection APIs", value: String(staFull.reflectionIndicators.length) },
        { label: "Cryptography APIs", value: String(staFull.cryptoUsage.length) },
        { label: "WebView Indicators", value: String(staFull.webviewIndicators.length) },
        { label: "Unique Domains", value: staFull.uniqueDomains.join(", ") || "None" },
      ],
    });
    sections.push({
      title: "Static Findings (Confirmed vs Heuristic)",
      items: staFull.findings.map((f) => ({
        label: f.name,
        value: `${f.technicalEvidence} | Loc: ${f.location} | Fix: ${f.remediation}`,
        badge: `${f.severity.toUpperCase()} / ${f.confidence.toUpperCase()}`,
        evidenceId: staFull.id,
      })),
      emptyNote: "No static findings recorded.",
    });
  } else if (reportType === "static") {
    sections.push({ title: "Static Analysis Findings", items: [], emptyNote: "No DEX/static analysis recorded for this scope." });
  }

  if ((reportType === "binary" || reportType === "technical") && binFull) {
    sections.push({
      title: "Binary Intelligence Header",
      items: [
        { label: "Format / Arch", value: `${binFull.format.toUpperCase()} / ${binFull.architecture}` },
        { label: "File Type", value: binFull.fileType },
        { label: "Entry Point", value: binFull.entryPoint ?? "—" },
        { label: "Overall Entropy", value: String(binFull.entropy.overall) },
        { label: "Sections / Segments", value: `${binFull.sections.length} / ${binFull.segments.length}` },
        { label: "Symbols / Exports", value: `${binFull.symbolsTotal} / ${binFull.exports.length}` },
      ],
    });
    sections.push({
      title: "Binary Sections",
      items: binFull.sections.map((s) => ({
        label: s.name,
        value: `type=${s.type} offset=0x${s.fileOffset.toString(16)} size=${s.size}B flags=${s.flags.join("") || "none"} entropy=${s.entropy ?? "?"}`,
        evidenceId: binFull.id,
      })),
    });
  } else if (reportType === "binary") {
    sections.push({ title: "Binary Intelligence", items: [], emptyNote: "No binary analysis recorded for this scope." });
  }

  if (reportType === "libraries" || reportType === "technical" || reportType === "binary") {
    const binDeps = binFull
      ? binFull.dependencies.map((d) => ({
          label: d,
          value: `Imported by ${binFull.file.name}`,
          badge: binFull.format === "pe" ? "DLL" : "SHARED-LIB",
          evidenceId: binFull.id,
        }))
      : [];
    const libItems = [
      ...binDeps,
      ...libraries.map((l) => ({
        label: l.name,
        value: `${l.detail} (${l.projectName})`,
        badge: l.kind.toUpperCase(),
        evidenceId: l.evidenceId,
      })),
    ];
    sections.push({
      title: "Libraries & Dependencies",
      items: libItems,
      emptyNote: "No library dependencies extracted yet for this scope.",
    });
  }

  if (reportType === "security" || reportType === "executive" || reportType === "technical") {
    sections.push({
      title: "Security Findings & Remediation",
      items: sec.findings.map((f) => ({
        label: `[${f.ruleId}] ${f.title}`,
        value: `Evidence: ${f.technicalEvidence} | Loc: ${f.sourceLocation} | Impact: ${f.potentialConsequences} | Fix: ${f.remediation}`,
        badge: `${f.severity.toUpperCase()} / ${f.confidence.toUpperCase()} (+${f.weightContribution})`,
        evidenceId: f.ruleId,
      })),
      emptyNote: "No rule-based security findings triggered for this scope.",
    });
  }

  if (reportType === "comparison") {
    if (cmpFull) {
      sections.push({
        title: "Comparison Summary",
        items: [
          { label: "Baseline", value: `${cmpFull.left.name} (${cmpFull.left.sha256})` },
          { label: "Candidate", value: `${cmpFull.right.name} (${cmpFull.right.sha256})` },
          { label: "Byte-Identical", value: cmpFull.identicalBytes ? "YES" : "NO" },
          { label: "Changes", value: `+${cmpFull.summary.addedTotal} added, -${cmpFull.summary.removedTotal} removed, ~${cmpFull.summary.modifiedTotal} modified, =${cmpFull.summary.unchangedTotal} unchanged` },
          { label: "New Sensitive Perms", value: cmpFull.summary.newDangerousPermissions.join(", ") || "None" },
          { label: "Changed Exported Components", value: cmpFull.summary.changedExportedComponents.join("; ") || "None" },
        ],
      });
    } else {
      sections.push({ title: "Comparison Summary", items: [], emptyNote: "No comparison saved yet. Run a comparison first." });
    }
  }

  if (evidence.length > 0 && (reportType === "technical" || reportType === "executive")) {
    sections.push({
      title: "Evidence Locations & Ledger",
      items: evidence.map((e) => ({
        label: e.operation,
        value: `Provider: ${e.providerName ?? e.providerId ?? "REA"} | Confidence: ${e.confidence ?? "observed"}`,
        evidenceId: e.evidenceId,
      })),
    });
  }

  const generatedAt = new Date().toISOString();
  const digestSeed = JSON.stringify({
    reportType,
    scope: projectId,
    sha256: fileSha256,
    sectionsCount: sections.length,
    findingsCount: sec.counts.total,
    score: sec.riskScore.score,
  });
  const reproducibleDigest = createHash("sha256").update(digestSeed).digest("hex");
  const reportId = `rep_${reproducibleDigest.slice(0, 16)}`;

  return {
    schemaVersion: "project-xray.report.v2",
    reportId,
    reproducibleDigest,
    reportType,
    title: REPORT_TITLES[reportType],
    generatedAt,
    scopeLabel: project ? project.name : "All Workspace Targets",
    fileInfo: {
      name: fileName,
      sha256: fileSha256,
      sizeBytes: primaryArtifact?.sizeBytes ?? binFull?.file.sizeBytes ?? null,
      targetType: project?.targetType ?? binFull?.format ?? null,
    },
    riskSummary: {
      score: sec.riskScore.score,
      band: sec.riskScore.band,
      confirmed: sec.counts.confirmed,
      suspected: sec.counts.suspected,
      informational: sec.counts.informational,
    },
    sections,
    limitations,
    disclaimer:
      "PROJECT X-RAY reports contain real observed and derived static evidence only. Missing data is left explicit, and heuristic indicators are never stated as confirmed vulnerabilities.",
  };
}

export function renderReportCsv(report: GeneratedReport): string {
  const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = ["report_id,section,label,badge,value,evidence_id"];
  for (const s of report.sections) {
    for (const item of s.items) {
      lines.push(
        [report.reportId, s.title, item.label, item.badge ?? "", item.value, item.evidenceId ?? ""].map(esc).join(",")
      );
    }
  }
  return lines.join("\n") + "\n";
}

function htmlEsc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function renderReportHtml(report: GeneratedReport): string {
  const sectionHtml = report.sections
    .map((s) => {
      const rows = s.items.length
        ? `<table><thead><tr><th>Item</th><th>Status</th><th>Details</th><th>Evidence</th></tr></thead><tbody>${s.items
            .map(
              (i) =>
                `<tr><td class="mono">${htmlEsc(i.label)}</td><td>${i.badge ? `<span class="badge">${htmlEsc(i.badge)}</span>` : ""}</td><td>${htmlEsc(i.value)}</td><td class="mono dim">${htmlEsc(i.evidenceId ?? "—")}</td></tr>`
            )
            .join("")}</tbody></table>`
        : `<p class="empty">${htmlEsc(s.emptyNote ?? "No records.")}</p>`;
      return `<section><h2>${htmlEsc(s.title)}</h2>${rows}</section>`;
    })
    .join("");

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${htmlEsc(report.title)} — ${htmlEsc(report.reportId)}</title>
<style>
  body{font-family:Inter,system-ui,sans-serif;background:#07090b;color:#e4e4e7;margin:0;padding:40px;line-height:1.5}
  .wrap{max-width:1040px;margin:0 auto}
  header{border-bottom:1px solid #27272a;padding-bottom:20px;margin-bottom:24px;display:flex;justify-content:space-between;align-items:flex-end;gap:16px}
  h1{margin:0;font-size:26px;color:#fff} h2{font-size:15px;color:#00e87b;margin:24px 0 10px;text-transform:uppercase;letter-spacing:.08em}
  .meta{font-family:monospace;font-size:12px;color:#a1a1aa}
  .score{background:#0d1411;border:1px solid #00e87b55;border-radius:12px;padding:12px 18px;text-align:center}
  .score strong{display:block;font-size:26px;color:#00e87b;font-family:monospace}
  table{width:100%;border-collapse:collapse;background:#0d1014;border:1px solid #27272a;border-radius:8px;overflow:hidden;font-size:12px}
  th,td{padding:9px 12px;border-bottom:1px solid #1f2429;text-align:left;vertical-align:top;word-break:break-word}
  th{background:#11161a;color:#a1a1aa;font-family:monospace;font-size:10px;text-transform:uppercase}
  .mono{font-family:monospace} .dim{color:#71717a;font-size:11px}
  .badge{display:inline-block;padding:2px 7px;border-radius:999px;font-family:monospace;font-size:10px;background:#182026;color:#66f5b0;border:1px solid #00e87b44}
  .disclaimer{margin-top:28px;padding:12px 16px;background:#1a1508;border:1px solid #f59e0b55;border-radius:8px;font-size:12px;color:#fde68a}
  .empty{color:#71717a;font-size:12px;font-style:italic}
  @media print { body{background:#fff;color:#111} table{background:#fff;border-color:#ccc} th{background:#f3f4f6;color:#111} h2{color:#059669} .disclaimer{background:#fffbeb;color:#92400e} }
</style></head><body><div class="wrap">
<header><div><div class="meta">PROJECT X-RAY // ${htmlEsc(report.reportId)}</div><h1>${htmlEsc(report.title)}</h1><div class="meta">Scope: ${htmlEsc(report.scopeLabel)} · Generated: ${htmlEsc(report.generatedAt)}</div><div class="meta">Digest: ${htmlEsc(report.reproducibleDigest)}</div></div>
<div class="score"><strong>${report.riskSummary.score}/100</strong><span class="meta">${htmlEsc(report.riskSummary.band)} Risk</span></div></header>
${sectionHtml}
<section><h2>Analysis Limitations</h2><ul>${report.limitations.map((l) => `<li>${htmlEsc(l)}</li>`).join("")}</ul></section>
<div class="disclaimer">${htmlEsc(report.disclaimer)}</div>
</div></body></html>`;
}

export function renderReportPdf(report: GeneratedReport): Buffer {
  const lines: PdfLine[] = [
    { text: "PROJECT X-RAY  //  FORENSIC INTELLIGENCE REPORT", size: 9, bold: true, color: [0.0, 0.55, 0.3] },
    { text: report.title, size: 20, bold: true, gapAfter: 4 },
    { text: `Report ID: ${report.reportId}   |   Scope: ${report.scopeLabel}`, size: 9, color: [0.35, 0.38, 0.42] },
    { text: `Generated: ${report.generatedAt}`, size: 9, color: [0.35, 0.38, 0.42] },
    { text: `Reproducible Digest: ${report.reproducibleDigest}`, size: 8, color: [0.4, 0.43, 0.47], gapAfter: 8 },
    {
      text: `Risk Score: ${report.riskSummary.score}/100 (${report.riskSummary.band})  |  Confirmed: ${report.riskSummary.confirmed}  |  Suspected: ${report.riskSummary.suspected}  |  Info: ${report.riskSummary.informational}`,
      size: 10,
      bold: true,
      color: [0.0, 0.48, 0.25],
      gapAfter: 10,
    },
  ];

  for (const s of report.sections) {
    lines.push({ text: s.title.toUpperCase(), size: 11, bold: true, color: [0.05, 0.42, 0.24], gapAfter: 3 });
    if (s.items.length === 0) {
      lines.push({ text: s.emptyNote ?? "No data recorded.", size: 9, indent: 8, color: [0.45, 0.45, 0.45], gapAfter: 6 });
    } else {
      for (const item of s.items.slice(0, 60)) {
        const badgeText = item.badge ? `[${item.badge}] ` : "";
        const evText = item.evidenceId ? ` (ref: ${item.evidenceId})` : "";
        lines.push({
          text: `- ${badgeText}${item.label}: ${item.value}${evText}`,
          size: 8.8,
          indent: 8,
          gapAfter: 2,
        });
      }
      lines.push({ text: "", size: 4, gapAfter: 4 });
    }
  }

  lines.push({ text: "LIMITATIONS & DISCLAIMER", size: 11, bold: true, color: [0.55, 0.35, 0.05], gapAfter: 3 });
  for (const l of report.limitations) {
    lines.push({ text: `- ${l}`, size: 8.8, indent: 8 });
  }
  lines.push({ text: report.disclaimer, size: 8.5, bold: true, color: [0.45, 0.3, 0.05], gapAfter: 4 });

  return buildPdfBuffer(`${report.title} (${report.reportId})`, lines);
}
