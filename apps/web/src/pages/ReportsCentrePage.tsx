import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Download,
  FileCode,
  FileJson,
  FileSpreadsheet,
  FileText,
  Printer,
  ShieldCheck,
} from "lucide-react";
import type { ProjectSummary } from "../types";

type ReportType =
  | "executive"
  | "apk"
  | "static"
  | "security"
  | "binary"
  | "libraries"
  | "comparison"
  | "technical";

interface GeneratedReport {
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
  sections: Array<{
    title: string;
    items: Array<{ label: string; value: string; badge?: string; evidenceId?: string | null }>;
    emptyNote?: string;
  }>;
  limitations: string[];
  disclaimer: string;
}

const REPORT_TYPES: Array<{ id: ReportType; label: string; desc: string }> = [
  { id: "executive", label: "Executive Summary", desc: "Risk score, key findings & remediation overview" },
  { id: "apk", label: "Complete APK Analysis", desc: "Metadata, SDKs, permissions, components & signing" },
  { id: "static", label: "Static Analysis", desc: "DEX inventory, APIs, crypto, WebView & heuristic hits" },
  { id: "security", label: "Security Assessment", desc: "Transparent rule-based findings & risk weights" },
  { id: "binary", label: "Binary Intelligence", desc: "Headers, sections, entropy, symbols & exports" },
  { id: "libraries", label: "Library Inventory", desc: "DLL imports, shared libs & runtime constraints" },
  { id: "comparison", label: "File Comparison", desc: "Side-by-side content diff summary" },
  { id: "technical", label: "Technical Investigation", desc: "Full combined forensic dossier & evidence ledger" },
];

export function ReportsCentrePage({
  projects,
  onOpenEvidence,
}: {
  projects: ProjectSummary[];
  onOpenEvidence: (id: string) => void;
}) {
  const [reportType, setReportType] = useState<ReportType>("technical");
  const [projectId, setProjectId] = useState("");
  const [comparisonId, setComparisonId] = useState("");
  const [comparisons, setComparisons] = useState<Array<{ id: string; leftName: string; rightName: string }>>([]);
  const [report, setReport] = useState<GeneratedReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);

  const handleSaveSnapshot = async () => {
    setSaveMsg(null);
    const token = localStorage.getItem("xray_session_token");
    if (!token) {
      setSaveMsg("Sign in first to save persistent report snapshots.");
      return;
    }
    const res = await fetch("/api/saved-reports", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        type: reportType,
        ...(projectId ? { projectId } : {}),
        ...(comparisonId ? { comparisonId } : {}),
      }),
    });
    if (res.ok) setSaveMsg("Report snapshot saved to your workspace.");
    else {
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      setSaveMsg(err.error || "Could not save report.");
    }
  };

  useEffect(() => {
    void fetch("/api/software-compare")
      .then((r) => r.json())
      .then((d: { comparisons?: Array<{ id: string; leftName: string; rightName: string }> }) => {
        setComparisons(d.comparisons ?? []);
      })
      .catch(() => {});
  }, []);

  const buildUrl = (format: "json" | "csv" | "html" | "pdf") => {
    const params = new URLSearchParams({ type: reportType, format });
    if (projectId) params.set("projectId", projectId);
    if (comparisonId) params.set("comparisonId", comparisonId);
    return `/api/reports/generate?${params.toString()}`;
  };

  useEffect(() => {
    let active = true;
    setLoading(true);
    void fetch(buildUrl("json"))
      .then((r) => r.json())
      .then((d: GeneratedReport) => {
        if (active) setReport(d);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [reportType, projectId, comparisonId]);

  const exportJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `xray-${report.reportType}-${report.reportId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Reproducible Documentation Engine
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Reports & Investigation Dossiers
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Generate 8 structured report types from real Evidence — preview live and export as PDF, HTML, JSON, or CSV.
          </p>
        </div>

        {/* Export buttons */}
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => void handleSaveSnapshot()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-zinc-900 px-3 py-2 text-xs text-zinc-100 hover:border-[#00e87b]/40"
          >
            <Download className="h-3.5 w-3.5 text-[#00e87b]" />
            Save Snapshot
          </button>
          <a
            href={buildUrl("pdf")}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-3.5 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096]"
          >
            <Printer className="h-3.5 w-3.5" />
            PDF
          </a>
          <a
            href={buildUrl("html")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/12 px-3 py-2 text-xs font-medium text-[#66f5b0] hover:bg-[#00e87b]/20"
          >
            <FileCode className="h-3.5 w-3.5" />
            HTML
          </a>
          <button
            onClick={exportJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-white/25"
          >
            <FileJson className="h-3.5 w-3.5" />
            JSON
          </button>
          <a
            href={buildUrl("csv")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-white/25"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            CSV
          </a>
        </div>
      </header>

      {saveMsg && (
        <div className="rounded-lg border border-[#00e87b]/25 bg-[#00e87b]/[0.06] px-4 py-2 text-xs text-[#9ffad0]">
          {saveMsg}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[290px_1fr]">
        {/* Left: Report Type & Scope */}
        <div className="space-y-4">
          <div className="xray-card space-y-3 rounded-xl p-4">
            <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
              Scope Selection
            </div>
            <div>
              <label className="block font-mono text-[10px] text-zinc-400">Target Project</label>
              <select
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-2.5 py-2 text-xs text-zinc-100"
              >
                <option value="">Entire Lab Workspace</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>
            {reportType === "comparison" && (
              <div>
                <label className="block font-mono text-[10px] text-zinc-400">Comparison Run</label>
                <select
                  value={comparisonId}
                  onChange={(e) => setComparisonId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-2.5 py-2 text-xs text-zinc-100"
                >
                  <option value="">Latest comparison</option>
                  {comparisons.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.leftName} ↔ {c.rightName}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>

          <div className="xray-card space-y-1.5 rounded-xl p-3">
            <div className="px-2 pb-1 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
              Report Type (8)
            </div>
            {REPORT_TYPES.map((rt) => (
              <button
                key={rt.id}
                onClick={() => setReportType(rt.id)}
                className={`w-full rounded-lg border px-3 py-2.5 text-left transition ${
                  reportType === rt.id
                    ? "border-[#00e87b]/35 bg-[#00e87b]/12"
                    : "border-transparent hover:bg-white/[0.03]"
                }`}
              >
                <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
                  <FileText className={`h-3.5 w-3.5 ${reportType === rt.id ? "text-[#00e87b]" : "text-zinc-500"}`} />
                  {rt.label}
                </div>
                <div className="mt-0.5 pl-5 text-[11px] text-zinc-500">{rt.desc}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Right: Live Report Preview Dossier */}
        <div className="xray-card min-w-0 rounded-2xl p-6 sm:p-8 space-y-6">
          {loading || !report ? (
            <div className="py-20 text-center font-mono text-xs text-zinc-500">Generating real report preview...</div>
          ) : (
            <>
              {/* Dossier Header */}
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/10 pb-5">
                <div className="min-w-0 space-y-1">
                  <div className="inline-flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.18em] text-[#00e87b]">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    PROJECT X-RAY // {report.reportId}
                  </div>
                  <h2 className="font-display text-2xl font-bold text-white">{report.title}</h2>
                  <div className="font-mono text-[11px] text-zinc-400">
                    Scope: <span className="text-zinc-200">{report.scopeLabel}</span> · Generated: {new Date(report.generatedAt).toLocaleString()}
                  </div>
                  <div className="truncate font-mono text-[10px] text-zinc-500">
                    Reproducible Digest: {report.reproducibleDigest}
                  </div>
                </div>
                <div className="rounded-xl border border-[#00e87b]/30 bg-[#00e87b]/[0.07] px-5 py-3 text-center">
                  <div className="font-mono text-3xl font-bold text-[#00e87b]">
                    {report.riskSummary.score}
                  </div>
                  <div className="font-mono text-[10px] uppercase text-zinc-300">
                    / 100 • {report.riskSummary.band}
                  </div>
                </div>
              </div>

              {/* Sections */}
              {report.sections.map((s) => (
                <div key={s.title} className="space-y-2.5">
                  <h3 className="border-l-2 border-[#00e87b] pl-2.5 font-mono text-xs font-semibold uppercase tracking-wider text-[#66f5b0]">
                    {s.title} ({s.items.length})
                  </h3>
                  {s.items.length === 0 ? (
                    <div className="rounded-lg border border-dashed border-white/10 bg-[#060809] px-4 py-3 text-xs italic text-zinc-500">
                      {s.emptyNote ?? "No data recorded."}
                    </div>
                  ) : (
                    <div className="overflow-hidden rounded-xl border border-white/8">
                      <table className="w-full text-left text-xs">
                        <tbody className="divide-y divide-white/6 bg-[#060809]">
                          {s.items.map((item, idx) => (
                            <tr key={idx} className="hover:bg-white/[0.02]">
                              <td className="w-1/4 px-3.5 py-2.5 font-mono text-[11px] text-zinc-200 break-all">
                                {item.label}
                              </td>
                              <td className="w-28 px-2 py-2.5">
                                {item.badge && (
                                  <span className="inline-block rounded border border-[#00e87b]/25 bg-[#00e87b]/10 px-1.5 py-0.5 font-mono text-[9px] uppercase text-[#66f5b0]">
                                    {item.badge}
                                  </span>
                                )}
                              </td>
                              <td className="px-3.5 py-2.5 text-zinc-300 break-words">{item.value}</td>
                              <td className="w-28 px-3 py-2.5 text-right font-mono text-[10px]">
                                {item.evidenceId ? (
                                  item.evidenceId.startsWith("ev_") ? (
                                    <button
                                      onClick={() => onOpenEvidence(item.evidenceId!)}
                                      className="text-[#66f5b0] hover:underline"
                                    >
                                      {item.evidenceId.slice(0, 10)}…
                                    </button>
                                  ) : (
                                    <span className="text-zinc-500">{item.evidenceId.slice(0, 12)}</span>
                                  )
                                ) : (
                                  <span className="text-zinc-600">—</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              ))}

              {/* Limitations & Disclaimer */}
              <div className="space-y-2 border-t border-white/10 pt-5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                  Analysis Limitations
                </div>
                <ul className="list-disc space-y-1 pl-5 text-xs text-zinc-400">
                  {report.limitations.map((l, i) => <li key={i}>{l}</li>)}
                </ul>
              </div>

              <div className="flex items-start gap-2 rounded-xl border border-amber-500/25 bg-amber-500/[0.06] px-4 py-3 text-xs text-amber-200">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <span>{report.disclaimer}</span>
              </div>

              <div className="text-right font-mono text-[10px] text-zinc-500">
                <Download className="mr-1 inline h-3 w-3" />
                Reproducible export supports PDF, HTML, JSON, and CSV.
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
