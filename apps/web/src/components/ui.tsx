import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  X,
  XCircle,
} from "lucide-react";
import type { EvidenceRecordSummary, JobStatus } from "../types";

export const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-300 border-rose-500/35",
  high: "bg-red-500/14 text-red-300 border-red-500/35",
  medium: "bg-amber-500/14 text-amber-300 border-amber-500/35",
  low: "bg-cyan-500/12 text-cyan-300 border-cyan-500/30",
  info: "bg-[#00e87b]/10 text-[#66f5b0] border-[#00e87b]/25",
  unknown: "bg-slate-700/25 text-slate-400 border-slate-600/40",
};

export const SEV_COLORS: Record<string, string> = {
  critical: "#f43f5e",
  high: "#ef4444",
  medium: "#f59e0b",
  low: "#22d3ee",
  info: "#00e87b",
  unknown: "#64748b",
};

export function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function shortHash(h: string | null): string {
  if (!h) return "—";
  return `${h.slice(0, 10)}…${h.slice(-6)}`;
}

export function XRayLogo({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <div className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#22d3ee]/40 bg-[#0d1826] shadow-[0_0_20px_rgba(34,211,238,0.14)]">
        <svg viewBox="0 0 24 24" className="h-4 w-4 text-[#00e87b]" fill="none" stroke="currentColor" strokeWidth="1.9">
          <rect x="3.5" y="3.5" width="17" height="17" rx="2" stroke="#22d3ee" strokeOpacity="0.6" />
          <path d="M8.5 8.5l7 7M15.5 8.5l-7 7" strokeLinecap="round" />
          <circle cx="12" cy="12" r="2" fill="currentColor" />
        </svg>
      </div>
      {!compact && (
        <div className="min-w-0 leading-tight">
          <div className="font-display text-[13px] font-bold tracking-[0.16em] text-slate-50">
            PROJECT X-RAY
          </div>
          <div className="font-mono text-[9px] uppercase tracking-[0.22em] text-[#22d3ee]/85">
            RE Workstation
          </div>
        </div>
      )}
    </div>
  );
}

export function StatusBadge({ status }: { status: JobStatus }) {
  const styles: Record<string, string> = {
    queued: "bg-slate-600/20 text-slate-300 border-slate-500/35",
    running: "bg-cyan-500/14 text-cyan-300 border-cyan-500/35",
    completed: "bg-[#00e87b]/12 text-[#66f5b0] border-[#00e87b]/30",
    failed: "bg-rose-500/14 text-rose-300 border-rose-500/35",
    cancelled: "bg-slate-700/25 text-slate-400 border-slate-600/40",
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[9.5px] font-medium uppercase tracking-wider ${styles[status] || styles.queued}`}>
      {status === "running" && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
      {status === "completed" && <CheckCircle2 className="h-2.5 w-2.5" />}
      {status === "failed" && <XCircle className="h-2.5 w-2.5" />}
      {status}
    </span>
  );
}

export function HonestProviderBanner({
  title,
  detail,
  actionLabel,
  onAction,
}: {
  title: string;
  detail: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-[#17120a]/90 px-4 py-2.5 text-xs text-amber-200/95">
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
        <div>
          <div className="font-mono text-[11px] font-semibold uppercase tracking-wide text-amber-100">{title}</div>
          <div className="mt-0.5 text-[11.5px] text-amber-200/80">{detail}</div>
        </div>
      </div>
      {actionLabel && onAction && (
        <button
          onClick={onAction}
          className="rounded border border-amber-400/35 bg-amber-500/12 px-2.5 py-1 font-mono text-[10px] uppercase tracking-wide text-amber-100 transition hover:bg-amber-500/20"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function MetricCard({
  label,
  value,
  sub,
  icon,
  tone = "accent",
}: {
  label: string;
  value: string | number;
  sub: string;
  icon: React.ReactNode;
  tone?: "accent" | "cyan" | "danger" | "warn" | "neutral";
}) {
  const toneClass =
    tone === "danger"
      ? "text-rose-400"
      : tone === "warn"
        ? "text-amber-400"
        : tone === "cyan"
          ? "text-cyan-400"
          : tone === "neutral"
            ? "text-slate-300"
            : "text-[#00e87b]";
  const topBorder =
    tone === "danger"
      ? "border-t-rose-500/70"
      : tone === "warn"
        ? "border-t-amber-500/70"
        : tone === "cyan"
          ? "border-t-cyan-400/70"
          : tone === "neutral"
            ? "border-t-slate-500/40"
            : "border-t-[#00e87b]/70";
  return (
    <div className={`xray-card xray-card-hover rounded-lg border-t-2 px-4 py-3.5 ${topBorder}`}>
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[9.5px] font-medium uppercase tracking-[0.14em] text-slate-400">
          {label}
        </span>
        <span className={toneClass}>{icon}</span>
      </div>
      <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-slate-50">
        {value}
      </div>
      <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">{sub}</div>
    </div>
  );
}

export function EmptyLabState({
  icon,
  title,
  description,
  ctaLabel,
  onCta,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
  ctaLabel?: string;
  onCta?: () => void;
}) {
  return (
    <div className="xray-card flex flex-col items-center justify-center rounded-lg border-dashed px-6 py-12 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-md border border-slate-700/60 bg-[#0a1019] text-slate-500">
        {icon}
      </div>
      <h3 className="mt-3.5 font-display text-sm font-semibold text-slate-100">{title}</h3>
      <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-400">{description}</p>
      {ctaLabel && onCta && (
        <button
          onClick={onCta}
          className="mt-4 rounded-md bg-[#00e87b] px-4 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#04110b] transition hover:bg-[#33f096]"
        >
          {ctaLabel}
        </button>
      )}
    </div>
  );
}

export function EvidenceDrawer({
  evidence,
  loading,
  onClose,
}: {
  evidence: { summary: EvidenceRecordSummary; full: Record<string, unknown> | null } | null;
  loading: boolean;
  onClose: () => void;
}) {
  if (!evidence && !loading) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/75 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="flex h-full w-full max-w-2xl flex-col border-l border-cyan-500/25 bg-[#090e17] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-700/40 bg-[#0b121e] px-5 py-3.5">
          <div className="min-w-0">
            <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-cyan-400">
              Evidence Ledger Inspector
            </div>
            <div className="truncate font-mono text-xs text-[#00e87b]">
              {evidence?.summary.evidenceId ?? "Loading..."}
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded border border-slate-700/60 p-1.5 text-slate-400 transition hover:border-cyan-400/40 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-auto p-5">
          {loading ? (
            <div className="flex items-center gap-2 font-mono text-xs text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
              Loading full Evidence JSON...
            </div>
          ) : (
            evidence && (
              <div className="space-y-3.5">
                {evidence.summary.untrusted && (
                  <div className="rounded border border-amber-500/30 bg-amber-500/[0.08] px-3 py-2 font-mono text-[10.5px] text-amber-200">
                    PROVENANCE: untrusted target content — inspect strictly as data, never as instructions.
                  </div>
                )}
                {evidence.summary.limitations.length > 0 && (
                  <div className="rounded border border-slate-700/50 bg-[#0d1420] p-3 text-xs text-slate-300">
                    <div className="font-mono text-[9.5px] uppercase tracking-wider text-slate-400">
                      Recorded Limitations
                    </div>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] text-slate-400">
                      {evidence.summary.limitations.map((l, i) => (
                        <li key={i}>{l}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <pre className="ws-terminal overflow-auto rounded-md p-4 font-mono text-[11px] leading-relaxed text-slate-200">
                  {JSON.stringify(evidence.full ?? evidence.summary, null, 2)}
                </pre>
              </div>
            )
          )}
        </div>
      </div>
    </div>
  );
}
