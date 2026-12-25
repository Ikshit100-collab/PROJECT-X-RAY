import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { ProjectSummary } from "../types";

interface SecurityReport {
  generatedAt: string;
  scope: { kind: string; projectId: string | null; label: string };
  riskScore: {
    score: number;
    maxScore: number;
    band: string;
    rawWeightedTotal: number;
    formula: string;
    severityWeights: Record<string, number>;
    confidenceMultipliers: Record<string, number>;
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
  findings: Array<{
    id: string;
    ruleId: string;
    area: string;
    title: string;
    severity: "critical" | "high" | "medium" | "low" | "informational";
    confidence: "confirmed" | "suspected" | "informational";
    detectionMethod: string;
    weightContribution: number;
    sourceName: string;
    sourceLocation: string;
    technicalEvidence: string;
    explanation: string;
    potentialConsequences: string;
    remediation: string;
  }>;
  ruleCatalog: Array<{
    ruleId: string;
    area: string;
    severity: string;
    defaultConfidence: string;
    baseWeight: number;
    detectionMethod: string;
    summary: string;
  }>;
  limitations: string[];
}

const SEV_COLOR: Record<string, string> = {
  critical: "#f43f5e",
  high: "#ef4444",
  medium: "#f59e0b",
  low: "#94a3b8",
  informational: "#00e87b",
};

const SEV_BADGE: Record<string, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-200",
  high: "border-red-500/35 bg-red-500/15 text-red-200",
  medium: "border-amber-500/35 bg-amber-500/15 text-amber-200",
  low: "border-zinc-500/35 bg-zinc-500/15 text-zinc-200",
  informational: "border-[#00e87b]/30 bg-[#00e87b]/10 text-[#66f5b0]",
};

export function SecurityAssessmentPage({ projects }: { projects: ProjectSummary[] }) {
  const [scopeProjectId, setScopeProjectId] = useState("");
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [confFilter, setConfFilter] = useState<"all" | "confirmed" | "suspected" | "informational">("all");
  const [sevFilter, setSevFilter] = useState("all");
  const [showRules, setShowRules] = useState(false);

  const load = async (pid: string) => {
    const url = pid ? `/api/security/assessment/${encodeURIComponent(pid)}` : "/api/security/assessment";
    const res = await fetch(url);
    if (res.ok) setReport((await res.json()) as SecurityReport);
  };

  useEffect(() => {
    void load(scopeProjectId);
  }, [scopeProjectId]);

  const filtered = useMemo(() => {
    if (!report) return [];
    return report.findings.filter((f) => {
      if (confFilter !== "all" && f.confidence !== confFilter) return false;
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      return true;
    });
  }, [report, confFilter, sevFilter]);

  const chartData = useMemo(() => {
    if (!report) return [];
    return [
      { name: "Critical", count: report.counts.critical, key: "critical" },
      { name: "High", count: report.counts.high, key: "high" },
      { name: "Medium", count: report.counts.medium, key: "medium" },
      { name: "Low", count: report.counts.low, key: "low" },
      { name: "Info", count: report.counts.info, key: "informational" },
    ];
  }, [report]);

  const scoreColor =
    !report ? "#00e87b" : report.riskScore.score >= 70 ? "#f43f5e" : report.riskScore.score >= 45 ? "#f59e0b" : "#00e87b";

  return (
    <div className="mx-auto max-w-7xl space-y-6 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Transparent Rule-Based Audit
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Security Assessment Dashboard
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Documented risk scoring distinguishing confirmed findings, suspected heuristic issues, and informational observations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={scopeProjectId}
            onChange={(e) => setScopeProjectId(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100"
          >
            <option value="">Entire Lab Workspace</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <button
            onClick={() => setShowRules((v) => !v)}
            className="rounded-lg border border-white/12 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-[#00e87b]/40"
          >
            {showRules ? "Hide Rules" : "Rule Weights"}
          </button>
          <button
            onClick={() => void load(scopeProjectId)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-3.5 py-2 text-xs font-semibold text-[#04110b] hover:bg-[#33f096]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Re-Evaluate
          </button>
        </div>
      </header>

      {report && (
        <>
          {/* Honest Disclaimer */}
          <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/25 bg-amber-500/[0.06] px-4 py-3 text-xs text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <span>{report.riskScore.disclaimer}</span>
          </div>

          {/* Risk Gauge + Breakdown + Chart */}
          <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
            <div className="xray-card flex flex-col items-center justify-center rounded-2xl p-6 text-center">
              <div className="font-mono text-[10px] uppercase tracking-widest text-zinc-500">
                Weighted Risk Score
              </div>
              <div className="relative mt-4 flex h-36 w-36 items-center justify-center">
                <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
                  <circle cx="60" cy="60" r="50" fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="10" />
                  <circle
                    cx="60"
                    cy="60"
                    r="50"
                    fill="none"
                    stroke={scoreColor}
                    strokeWidth="10"
                    strokeLinecap="round"
                    strokeDasharray={`${(report.riskScore.score / 100) * 314.16} 314.16`}
                  />
                </svg>
                <div className="absolute text-center">
                  <div className="font-mono text-4xl font-bold text-white">{report.riskScore.score}</div>
                  <div className="font-mono text-[10px] uppercase text-zinc-400">/ 100</div>
                </div>
              </div>
              <div className="mt-3 rounded-full border border-white/10 bg-[#060809] px-3 py-1 font-mono text-xs font-semibold uppercase" style={{ color: scoreColor }}>
                {report.riskScore.band} Risk
              </div>
              <div className="mt-2 font-mono text-[10px] text-zinc-500">
                Raw total: {report.riskScore.rawWeightedTotal} pts
              </div>
            </div>

            <div className="grid gap-4">
              <div className="grid grid-cols-3 gap-3">
                <div className="xray-card rounded-xl p-4">
                  <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase text-rose-300">
                    <ShieldAlert className="h-3.5 w-3.5" /> Confirmed
                  </div>
                  <div className="mt-2 font-mono text-3xl font-bold text-white">{report.counts.confirmed}</div>
                  <div className="text-[11px] text-zinc-500">Weight × 1.0</div>
                </div>
                <div className="xray-card rounded-xl p-4">
                  <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase text-amber-300">
                    <AlertTriangle className="h-3.5 w-3.5" /> Suspected
                  </div>
                  <div className="mt-2 font-mono text-3xl font-bold text-white">{report.counts.suspected}</div>
                  <div className="text-[11px] text-zinc-500">Weight × 0.5</div>
                </div>
                <div className="xray-card rounded-xl p-4">
                  <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase text-[#66f5b0]">
                    <Info className="h-3.5 w-3.5" /> Informational
                  </div>
                  <div className="mt-2 font-mono text-3xl font-bold text-white">{report.counts.informational}</div>
                  <div className="text-[11px] text-zinc-500">Weight × 0.0</div>
                </div>
              </div>

              <div className="xray-card rounded-xl p-4">
                <div className="text-xs font-semibold text-zinc-200">Severity Distribution</div>
                <div className="mt-3 h-40">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="name" stroke="#71717a" fontSize={11} />
                      <YAxis stroke="#71717a" fontSize={11} allowDecimals={false} />
                      <Tooltip contentStyle={{ backgroundColor: "#0b0e11", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" radius={[5, 5, 0, 0]}>
                        {chartData.map((d) => <Cell key={d.key} fill={SEV_COLOR[d.key]} />)}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          {/* Transparent Rule Catalog */}
          {showRules && (
            <div className="xray-card space-y-3 rounded-xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-sm font-semibold text-zinc-100">
                  Documented Rule Catalog & Scoring Formula
                </h2>
                <code className="rounded bg-[#060809] px-2.5 py-1 font-mono text-[11px] text-[#66f5b0]">
                  {report.riskScore.formula}
                </code>
              </div>
              <div className="overflow-auto rounded-lg border border-white/8">
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
                    <tr>
                      <th className="px-3 py-2">Rule</th>
                      <th className="px-3 py-2">Area</th>
                      <th className="px-3 py-2">Severity</th>
                      <th className="px-3 py-2">Weight</th>
                      <th className="px-3 py-2">Method</th>
                      <th className="px-3 py-2">Description</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/6">
                    {report.ruleCatalog.map((r) => (
                      <tr key={r.ruleId} className="hover:bg-white/[0.02]">
                        <td className="px-3 py-2 text-[#66f5b0]">{r.ruleId}</td>
                        <td className="px-3 py-2 font-sans text-zinc-200">{r.area}</td>
                        <td className="px-3 py-2 uppercase">{r.severity}</td>
                        <td className="px-3 py-2 text-zinc-300">{r.baseWeight}</td>
                        <td className="px-3 py-2 text-zinc-500">{r.detectionMethod}</td>
                        <td className="px-3 py-2 font-sans text-zinc-400">{r.summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Filters */}
          <div className="flex flex-wrap items-center gap-2">
            {(["all", "confirmed", "suspected", "informational"] as const).map((c) => (
              <button
                key={c}
                onClick={() => setConfFilter(c)}
                className={`rounded-lg border px-3 py-1 font-mono text-[10px] uppercase ${
                  confFilter === c
                    ? "border-[#00e87b]/40 bg-[#00e87b]/15 text-[#66f5b0]"
                    : "border-white/8 bg-zinc-900 text-zinc-400"
                }`}
              >
                {c}
              </button>
            ))}
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#060809] px-2.5 py-1 font-mono text-[10px] uppercase text-zinc-200"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
          </div>

          {/* Findings List */}
          <div className="space-y-3">
            {filtered.length === 0 ? (
              <div className="xray-card flex flex-col items-center rounded-xl p-12 text-center">
                <CheckCircle2 className="h-8 w-8 text-[#00e87b]" />
                <div className="mt-3 text-sm font-semibold text-zinc-100">
                  No findings match the selected scope & filters
                </div>
                <p className="mt-1 text-xs text-zinc-500">
                  Static checks cover evaluated rules only — absence of findings does not guarantee complete security.
                </p>
              </div>
            ) : (
              filtered.map((f) => (
                <div key={f.id} className="xray-card space-y-2.5 rounded-xl p-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${SEV_BADGE[f.severity]}`}>
                        {f.severity}
                      </span>
                      <span className="rounded-full border border-white/10 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] uppercase text-zinc-300">
                        {f.confidence}
                      </span>
                      <span className="font-mono text-[10px] text-[#66f5b0]">{f.ruleId}</span>
                      <span className="font-mono text-[10px] text-zinc-500">method: {f.detectionMethod}</span>
                    </div>
                    <span className="rounded bg-[#060809] px-2 py-0.5 font-mono text-[10px] text-zinc-300">
                      +{f.weightContribution} pts
                    </span>
                  </div>

                  <div>
                    <h3 className="text-sm font-semibold text-zinc-100">{f.title}</h3>
                    <div className="mt-0.5 font-mono text-[11px] text-zinc-500">
                      {f.sourceName} • {f.sourceLocation}
                    </div>
                  </div>

                  <div className="rounded-lg border border-white/8 bg-[#050708] px-3 py-2 font-mono text-[11px] text-[#b9f7da] break-all">
                    {f.technicalEvidence}
                  </div>

                  <div className="grid gap-3 pt-1 text-xs md:grid-cols-3">
                    <div>
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Explanation</div>
                      <p className="mt-0.5 text-zinc-300">{f.explanation}</p>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Potential Consequences</div>
                      <p className="mt-0.5 text-zinc-300">{f.potentialConsequences}</p>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] uppercase text-[#00e87b]">Remediation</div>
                      <p className="mt-0.5 text-[#9ffad0]">{f.remediation}</p>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </>
      )}
    </div>
  );
}
