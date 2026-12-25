import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Download,
  GitCompare,
  Loader2,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { api } from "../api";
import { formatBytes, shortHash } from "../components/ui";
import type { ApkAnalysisSummary, BinaryAnalysisSummary } from "../types";

interface DiffList {
  added: string[];
  removed: string[];
  modified: Array<{ key: string; before: string; after: string; highlight?: boolean }>;
  unchangedCount: number;
}

interface FieldChange {
  field: string;
  before: string;
  after: string;
  status: "unchanged" | "modified";
  highlight?: boolean;
}

interface ComparisonResult {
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
  permissions: DiffList;
  activities: DiffList;
  services: DiffList;
  receivers: DiffList;
  providers: DiffList;
  nativeLibraries: DiffList;
  dexFiles: DiffList;
  strings: DiffList;
  resources: DiffList;
  certificates: DiffList;
  findings: DiffList;
  sections?: DiffList;
  symbols?: DiffList;
  dependencies?: DiffList;
  exports?: DiffList;
  note: string;
}

function DiffBlock({ title, diff }: { title: string; diff: DiffList }) {
  const hasChanges = diff.added.length > 0 || diff.removed.length > 0 || diff.modified.length > 0;
  return (
    <div className="xray-card rounded-xl p-4 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-display text-xs font-semibold uppercase tracking-wider text-zinc-200">
          {title}
        </h3>
        <div className="flex gap-2 font-mono text-[10px]">
          <span className="rounded bg-[#00e87b]/12 px-1.5 py-0.5 text-[#66f5b0]">+{diff.added.length}</span>
          <span className="rounded bg-rose-500/12 px-1.5 py-0.5 text-rose-300">-{diff.removed.length}</span>
          <span className="rounded bg-amber-500/12 px-1.5 py-0.5 text-amber-300">~{diff.modified.length}</span>
          <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-zinc-400">={diff.unchangedCount}</span>
        </div>
      </div>

      {hasChanges ? (
        <div className="max-h-56 space-y-1 overflow-auto font-mono text-[11px]">
          {diff.added.map((a, i) => (
            <div key={`a${i}`} className="rounded border border-[#00e87b]/25 bg-[#00e87b]/[0.07] px-2.5 py-1 text-[#9ffad0] break-all">
              + {a}
            </div>
          ))}
          {diff.removed.map((r, i) => (
            <div key={`r${i}`} className="rounded border border-rose-500/25 bg-rose-500/[0.07] px-2.5 py-1 text-rose-200 break-all">
              - {r}
            </div>
          ))}
          {diff.modified.map((m, i) => (
            <div
              key={`m${i}`}
              className={`rounded border px-2.5 py-1.5 break-all ${
                m.highlight
                  ? "border-rose-500/40 bg-rose-500/10 text-rose-100"
                  : "border-amber-500/25 bg-amber-500/[0.07] text-amber-200"
              }`}
            >
              <div className="font-semibold">~ {m.key}</div>
              <div className="text-[10px] opacity-80">
                before: {m.before} → after: {m.after}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="font-mono text-[11px] text-zinc-500">
          No differences ({diff.unchangedCount} unchanged).
        </div>
      )}
    </div>
  );
}

export function CompareWorkspacePage() {
  const [mode, setMode] = useState<"upload" | "existing">("upload");
  const [existingKind, setExistingKind] = useState<"apk" | "binary">("apk");
  const [leftFile, setLeftFile] = useState<File | null>(null);
  const [rightFile, setRightFile] = useState<File | null>(null);
  const [leftId, setLeftId] = useState("");
  const [rightId, setRightId] = useState("");
  const [apks, setApks] = useState<ApkAnalysisSummary[]>([]);
  const [bins, setBins] = useState<BinaryAnalysisSummary[]>([]);
  const [history, setHistory] = useState<Array<{ id: string; kind: string; leftName: string; rightName: string; createdAt: string }>>([]);
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const leftRef = useRef<HTMLInputElement>(null);
  const rightRef = useRef<HTMLInputElement>(null);

  const loadMeta = async () => {
    try {
      const [a, b, h] = await Promise.all([
        api.listApkAnalyses(),
        api.listBinaryAnalyses(),
        fetch("/api/software-compare").then((r) => r.json() as Promise<{ comparisons: typeof history }>),
      ]);
      setApks(a.analyses);
      setBins(b.analyses);
      setHistory(h.comparisons ?? []);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadMeta();
  }, []);

  const handleUploadCompare = async () => {
    if (!leftFile || !rightFile) {
      setError("Upload both a Baseline (Left) and Candidate (Right) file.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append("left", leftFile);
      fd.append("right", rightFile);
      const res = await fetch("/api/software-compare/upload", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Comparison failed.");
      setResult(data as ComparisonResult);
      await loadMeta();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Comparison failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleExistingCompare = async () => {
    if (!leftId || !rightId) {
      setError("Select two analyzed files to compare.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const res = await fetch("/api/software-compare/existing", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: existingKind, leftId, rightId }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Comparison failed.");
      setResult(data as ComparisonResult);
      await loadMeta();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Comparison failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Real-Content Differential Engine
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Software Comparison Workspace
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Side-by-side comparison of real APK or binary contents — never inferred from filenames or version strings alone.
          </p>
        </div>

        {result && (
          <div className="flex gap-2">
            <a
              href={`/api/software-compare/${result.id}/report?format=markdown`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/12 px-3 py-1.5 text-xs font-medium text-[#66f5b0]"
            >
              <Download className="h-3.5 w-3.5" /> Report .md
            </a>
            <a
              href={`/api/software-compare/${result.id}/report?format=json`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200"
            >
              <Download className="h-3.5 w-3.5" /> .json
            </a>
          </div>
        )}
      </header>

      {/* Intake Card */}
      <div className="xray-card space-y-4 rounded-2xl p-5">
        <div className="inline-flex rounded-lg border border-white/8 bg-[#060809] p-1">
          <button
            onClick={() => setMode("upload")}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium ${mode === "upload" ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400"}`}
          >
            Upload Two Files
          </button>
          <button
            onClick={() => setMode("existing")}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium ${mode === "existing" ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400"}`}
          >
            Compare Existing Scans
          </button>
        </div>

        {mode === "upload" ? (
          <div className="grid gap-4 md:grid-cols-2">
            {[
              { label: "Baseline File (Left)", file: leftFile, setFile: setLeftFile, ref: leftRef },
              { label: "Candidate File (Right)", file: rightFile, setFile: setRightFile, ref: rightRef },
            ].map((slot) => (
              <div
                key={slot.label}
                onClick={() => slot.ref.current?.click()}
                className="cursor-pointer rounded-xl border-2 border-dashed border-zinc-700/80 bg-[#060809] px-4 py-6 text-center transition hover:border-[#00e87b]/50"
              >
                <input
                  ref={slot.ref}
                  type="file"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) slot.setFile(f);
                  }}
                />
                <Upload className="mx-auto h-5 w-5 text-[#00e87b]" />
                <div className="mt-2 font-mono text-[10px] uppercase text-zinc-400">{slot.label}</div>
                <div className="mt-1 truncate text-xs font-semibold text-zinc-100">
                  {slot.file ? `${slot.file.name} (${formatBytes(slot.file.size)})` : "Click to select APK or binary"}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="grid gap-3 md:grid-cols-[140px_1fr_1fr]">
            <select
              value={existingKind}
              onChange={(e) => {
                setExistingKind(e.target.value as "apk" | "binary");
                setLeftId("");
                setRightId("");
              }}
              className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100"
            >
              <option value="apk">APKs ({apks.length})</option>
              <option value="binary">Binaries ({bins.length})</option>
            </select>
            <select value={leftId} onChange={(e) => setLeftId(e.target.value)} className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100">
              <option value="">Select baseline...</option>
              {(existingKind === "apk" ? apks : bins).map((x) => (
                <option key={x.id} value={x.id}>{x.fileName}</option>
              ))}
            </select>
            <select value={rightId} onChange={(e) => setRightId(e.target.value)} className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100">
              <option value="">Select candidate...</option>
              {(existingKind === "apk" ? apks : bins).map((x) => (
                <option key={x.id} value={x.id}>{x.fileName}</option>
              ))}
            </select>
          </div>
        )}

        {error && <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">{error}</div>}

        <div className="flex justify-end">
          <button
            disabled={busy}
            onClick={() => void (mode === "upload" ? handleUploadCompare() : handleExistingCompare())}
            className="inline-flex items-center gap-2 rounded-lg bg-[#00e87b] px-5 py-2.5 text-xs font-semibold text-[#04110b] hover:bg-[#33f096] disabled:opacity-50"
          >
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <GitCompare className="h-4 w-4" />}
            {busy ? "Comparing Contents..." : "Run Comparison"}
          </button>
        </div>
      </div>

      {/* Results */}
      {result && (
        <div className="space-y-5">
          {/* Summary counts */}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <div className="xray-card rounded-xl p-4">
              <div className="font-mono text-[10px] uppercase text-zinc-500">Byte Match</div>
              <div className={`mt-1 font-mono text-lg font-bold ${result.identicalBytes ? "text-[#00e87b]" : "text-amber-300"}`}>
                {result.identicalBytes ? "IDENTICAL" : "DIFFERENT"}
              </div>
            </div>
            <div className="xray-card rounded-xl p-4">
              <div className="font-mono text-[10px] uppercase text-[#00e87b]">Added</div>
              <div className="mt-1 font-mono text-2xl font-bold text-[#66f5b0]">+{result.summary.addedTotal}</div>
            </div>
            <div className="xray-card rounded-xl p-4">
              <div className="font-mono text-[10px] uppercase text-rose-400">Removed</div>
              <div className="mt-1 font-mono text-2xl font-bold text-rose-300">-{result.summary.removedTotal}</div>
            </div>
            <div className="xray-card rounded-xl p-4">
              <div className="font-mono text-[10px] uppercase text-amber-400">Modified</div>
              <div className="mt-1 font-mono text-2xl font-bold text-amber-300">~{result.summary.modifiedTotal}</div>
            </div>
            <div className="xray-card rounded-xl p-4">
              <div className="font-mono text-[10px] uppercase text-zinc-500">Unchanged</div>
              <div className="mt-1 font-mono text-2xl font-bold text-zinc-300">={result.summary.unchangedTotal}</div>
            </div>
          </div>

          {/* High-priority security highlights */}
          {(result.summary.newDangerousPermissions.length > 0 ||
            result.summary.changedExportedComponents.length > 0 ||
            result.summary.newSecurityFindings.length > 0) && (
            <div className="grid gap-3 md:grid-cols-3">
              {result.summary.newDangerousPermissions.length > 0 && (
                <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs">
                  <div className="flex items-center gap-1.5 font-semibold text-rose-200">
                    <ShieldAlert className="h-4 w-4" /> New Sensitive Permissions
                  </div>
                  <div className="mt-2 space-y-1 font-mono text-[11px] text-rose-100">
                    {result.summary.newDangerousPermissions.map((p) => <div key={p}>+ {p}</div>)}
                  </div>
                </div>
              )}
              {result.summary.changedExportedComponents.length > 0 && (
                <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs">
                  <div className="flex items-center gap-1.5 font-semibold text-amber-200">
                    <AlertTriangle className="h-4 w-4" /> Exported Component Changes
                  </div>
                  <div className="mt-2 space-y-1 font-mono text-[11px] text-amber-100">
                    {result.summary.changedExportedComponents.map((c, i) => <div key={i}>{c}</div>)}
                  </div>
                </div>
              )}
              {result.summary.newSecurityFindings.length > 0 && (
                <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs">
                  <div className="flex items-center gap-1.5 font-semibold text-rose-200">
                    <ShieldAlert className="h-4 w-4" /> Newly Detected Findings
                  </div>
                  <div className="mt-2 space-y-1 font-mono text-[11px] text-rose-100">
                    {result.summary.newSecurityFindings.map((f, i) => <div key={i}>+ {f}</div>)}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Side-by-side Metadata & Manifest Config */}
          <div className="xray-card overflow-hidden rounded-xl">
            <div className="border-b border-white/8 px-4 py-2.5 font-mono text-[10px] uppercase text-zinc-400">
              Side-by-Side Metadata & Configuration
            </div>
            <div className="overflow-auto">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="bg-[#0b0e11] text-[10px] uppercase text-zinc-500">
                  <tr>
                    <th className="px-4 py-2">Field</th>
                    <th className="px-4 py-2">Baseline ({result.left.name})</th>
                    <th className="px-4 py-2">Candidate ({result.right.name})</th>
                    <th className="px-4 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/6">
                  {[...result.metadata, ...result.manifestConfig].map((m, i) => (
                    <tr key={i} className={m.highlight ? "bg-rose-500/[0.06]" : m.status === "modified" ? "bg-amber-500/[0.04]" : ""}>
                      <td className="px-4 py-2 text-zinc-300">{m.field}</td>
                      <td className="break-all px-4 py-2 text-zinc-400">{m.before.length > 48 ? shortHash(m.before) : m.before}</td>
                      <td className="break-all px-4 py-2 text-zinc-100">{m.after.length > 48 ? shortHash(m.after) : m.after}</td>
                      <td className="px-4 py-2 uppercase">
                        <span className={m.status === "modified" ? (m.highlight ? "text-rose-300" : "text-amber-300") : "text-zinc-500"}>
                          {m.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Detailed Diff Cards */}
          <div className="grid gap-4 md:grid-cols-2">
            {result.kind === "apk" ? (
              <>
                <DiffBlock title="Permissions" diff={result.permissions} />
                <DiffBlock title="Security Findings" diff={result.findings} />
                <DiffBlock title="Activities" diff={result.activities} />
                <DiffBlock title="Services" diff={result.services} />
                <DiffBlock title="Receivers" diff={result.receivers} />
                <DiffBlock title="Providers" diff={result.providers} />
                <DiffBlock title="Native Libraries" diff={result.nativeLibraries} />
                <DiffBlock title="DEX Files" diff={result.dexFiles} />
                <DiffBlock title="Signing Certificates" diff={result.certificates} />
                <DiffBlock title="Resources & Assets" diff={result.resources} />
                <div className="md:col-span-2">
                  <DiffBlock title="Extracted Strings & URLs" diff={result.strings} />
                </div>
              </>
            ) : (
              <>
                {result.sections && <DiffBlock title="Binary Sections" diff={result.sections} />}
                {result.dependencies && <DiffBlock title="Dynamic Dependencies" diff={result.dependencies} />}
                {result.symbols && <DiffBlock title="Symbols" diff={result.symbols} />}
                {result.exports && <DiffBlock title="Exports" diff={result.exports} />}
                <div className="md:col-span-2">
                  <DiffBlock title="Extracted Strings" diff={result.strings} />
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Past Comparisons */}
      {history.length > 0 && (
        <div className="xray-card rounded-xl p-4">
          <div className="mb-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            Recent Saved Comparisons
          </div>
          <div className="flex flex-wrap gap-2">
            {history.slice(0, 8).map((h) => (
              <button
                key={h.id}
                onClick={async () => {
                  const res = await fetch(`/api/software-compare/${h.id}`);
                  if (res.ok) setResult((await res.json()) as ComparisonResult);
                }}
                className="rounded-lg border border-white/10 bg-[#060809] px-3 py-1.5 font-mono text-[10px] text-zinc-300 hover:border-[#00e87b]/40"
              >
                [{h.kind}] {h.leftName} ↔ {h.rightName}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
