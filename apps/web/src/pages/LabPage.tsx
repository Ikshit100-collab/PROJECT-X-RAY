import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bug,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  FileWarning,
  FlaskConical,
  Globe,
  HardDrive,
  KeyRound,
  Loader2,
  Lock,
  Network,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type {
  ApkAnalysisSummary,
  LabInfrastructureStatus,
  LabNetworkMode,
  LabSessionLogEntry,
  LabSessionRecord,
  ProjectSummary,
  StaticDynamicCorrelation,
} from "../types";

type ObsTab =
  | "correlation"
  | "startup"
  | "permissions"
  | "processes"
  | "files"
  | "network"
  | "dns"
  | "crashes"
  | "errors"
  | "timeline"
  | "logs";

export function LabPage({
  projects,
  onToast,
}: {
  projects: ProjectSummary[];
  onToast: (kind: "ok" | "err", text: string) => void;
}) {
  const [infra, setInfra] = useState<LabInfrastructureStatus | null>(null);
  const [loadingInfra, setLoadingInfra] = useState(false);
  const [sessions, setSessions] = useState<LabSessionRecord[]>([]);
  const [apkList, setApkList] = useState<ApkAnalysisSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<{
    session: LabSessionRecord;
    logs: LabSessionLogEntry[];
    correlation: StaticDynamicCorrelation;
  } | null>(null);
  const [obsTab, setObsTab] = useState<ObsTab>("correlation");

  // Create session form
  const [selectedApkId, setSelectedApkId] = useState("");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [targetName, setTargetName] = useState("");
  const [networkMode, setNetworkMode] = useState<LabNetworkMode>("airgapped");
  const [cpuCores, setCpuCores] = useState(2);
  const [memoryMb, setMemoryMb] = useState(2048);
  const [diskMb, setDiskMb] = useState(2048);
  const [maxDurationSec, setMaxDurationSec] = useState(120);
  const [purposeNote, setPurposeNote] = useState("");
  const [chkOwner, setChkOwner] = useState(false);
  const [chkNoProd, setChkNoProd] = useState(false);
  const [chkNet, setChkNet] = useState(false);
  const [chkDestroy, setChkDestroy] = useState(false);
  const [creating, setCreating] = useState(false);

  // Import external observations
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importing, setImporting] = useState(false);

  const loadStatus = useCallback(async () => {
    setLoadingInfra(true);
    try {
      setInfra(await api.labStatus());
    } catch {
      // Ignore
    } finally {
      setLoadingInfra(false);
    }
  }, []);

  const loadSessions = useCallback(async () => {
    try {
      const r = await api.labSessions();
      setSessions(r.sessions);
      if (!selectedId && r.sessions[0]) setSelectedId(r.sessions[0].id);
    } catch {
      // Ignore
    }
  }, [selectedId]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      setDetail(await api.labSessionDetail(id));
    } catch {
      setDetail(null);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
    void loadSessions();
    void api.listApkAnalyses().then((r) => setApkList(r.analyses)).catch(() => {});
  }, [loadStatus, loadSessions]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
    else setDetail(null);
  }, [selectedId, loadDetail]);

  const onSelectApk = (id: string) => {
    setSelectedApkId(id);
    const apk = apkList.find((a) => a.id === id);
    if (apk) {
      setTargetName(apk.fileName);
      setSelectedProjectId(apk.projectId ?? "");
    }
  };

  const canSubmit = chkOwner && chkNoProd && chkNet && chkDestroy && targetName.trim().length > 0 && purposeNote.trim().length >= 5;

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit) {
      onToast("err", "Confirm all 4 safety checkboxes, target name, and purpose note (5+ chars).");
      return;
    }
    setCreating(true);
    try {
      const apk = apkList.find((a) => a.id === selectedApkId);
      const res = await api.labCreateSession({
        projectId: selectedProjectId || null,
        apkAnalysisId: selectedApkId || null,
        targetName: targetName.trim(),
        targetSha256: apk?.sha256 ?? null,
        networkMode,
        cpuCores,
        memoryMb,
        diskMb,
        maxDurationSec,
        authorized: true,
        ownerConfirmed: true,
        noProductionDataConfirmed: true,
        isolatedNetworkAcknowledged: true,
        disposableTeardownAcknowledged: true,
        purposeNote: purposeNote.trim(),
      });
      onToast(
        "ok",
        res.session.status === "blocked_no_infra"
          ? "Session logged and safely blocked (no isolated emulator runner connected)."
          : "Authorized lab session created."
      );
      setPurposeNote("");
      setChkOwner(false);
      setChkNoProd(false);
      setChkNet(false);
      setChkDestroy(false);
      await loadSessions();
      setSelectedId(res.session.id);
      await loadDetail(res.session.id);
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to create lab session.");
    } finally {
      setCreating(false);
    }
  };

  const handleStart = async () => {
    if (!detail) return;
    try {
      await api.labStartSession(detail.session.id);
      onToast("ok", "Dispatched session to isolated X-RAY LAB runner.");
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Dynamic execution unavailable.");
    } finally {
      await loadDetail(detail.session.id);
      await loadSessions();
    }
  };

  const handleDestroy = async () => {
    if (!detail) return;
    try {
      await api.labDestroySession(detail.session.id);
      onToast("ok", "Environment destruction confirmed and logged.");
      await loadDetail(detail.session.id);
      await loadSessions();
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Destroy failed.");
    }
  };

  const handleDelete = async (id: string) => {
    if (!window.confirm("Delete this X-RAY LAB session and all session logs?")) return;
    try {
      await api.labDeleteSession(id);
      if (selectedId === id) setSelectedId(null);
      await loadSessions();
      onToast("ok", "Session deleted.");
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Delete failed.");
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    setImporting(true);
    try {
      const parsed = JSON.parse(importText) as Record<string, unknown>;
      await api.labImportObservations(detail.session.id, parsed);
      onToast("ok", "Imported external emulator observation bundle.");
      setImportOpen(false);
      setImportText("");
      await loadDetail(detail.session.id);
      await loadSessions();
      setObsTab("correlation");
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Invalid observation JSON.");
    } finally {
      setImporting(false);
    }
  };

  const obs = detail?.session.observations ?? null;

  return (
    <div className="mx-auto max-w-7xl space-y-6 xray-enter">
      {/* Header */}
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-amber-400">
            <FlaskConical className="h-3.5 w-3.5" />
            Optional Controlled Dynamic-Analysis Interface
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">X-RAY LAB</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Disposable Android emulator control plane & static-vs-dynamic correlation. Never executes targets on the application server.
          </p>
        </div>
        <button
          onClick={() => void loadStatus()}
          disabled={loadingInfra}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-zinc-900 px-3 py-2 font-mono text-[11px] text-zinc-200 hover:border-[#00e87b]/35"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loadingInfra ? "animate-spin" : ""}`} />
          Re-probe Infrastructure
        </button>
      </header>

      {/* Honest Infrastructure Readiness Banner */}
      <div
        className={`rounded-xl border p-5 ${
          infra?.readyForDynamicExecution
            ? "border-[#00e87b]/35 bg-[#071810]/70"
            : "border-amber-500/35 bg-amber-950/25"
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-3xl space-y-1.5">
            <div className="flex items-center gap-2">
              {infra?.readyForDynamicExecution ? (
                <CheckCircle2 className="h-5 w-5 text-[#00e87b]" />
              ) : (
                <AlertTriangle className="h-5 w-5 text-amber-400" />
              )}
              <span className="font-display text-sm font-bold text-zinc-50">
                {infra?.readyForDynamicExecution
                  ? "External Isolated Emulator Runner Connected"
                  : "Dynamic Execution Unavailable on This Host (Honest Status)"}
              </span>
              <span className="rounded-full border border-white/10 bg-black/40 px-2 py-0.5 font-mono text-[10px] uppercase text-zinc-300">
                Host Execution: FORBIDDEN
              </span>
            </div>
            <p className="text-xs leading-relaxed text-zinc-300">
              {infra?.policyNotice ??
                "X-RAY LAB strictly forbids running uploaded software on the main Project X-Ray web server."}
            </p>
            <p className="font-mono text-[11px] text-zinc-400">{infra?.remoteRunner.message}</p>
          </div>
          <div className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 font-mono text-[10px] text-zinc-400">
            <div>Platform: <span className="text-zinc-200">{infra?.platform ?? "—"}</span></div>
            <div>Mode: <span className={infra?.readyForDynamicExecution ? "text-[#00e87b]" : "text-amber-400"}>{infra?.mode ?? "checking"}</span></div>
            <div>Anti-Evasion: <span className="text-zinc-200">Defensive Only</span></div>
          </div>
        </div>

        {/* Missing Infra Grid */}
        {infra && !infra.readyForDynamicExecution && (
          <div className="mt-4 grid gap-4 border-t border-white/10 pt-4 lg:grid-cols-2">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-wider text-amber-300">
                Missing Infrastructure ({infra.missingRequirements.length})
              </div>
              <ul className="mt-2 space-y-1 text-xs text-zinc-300">
                {infra.missingRequirements.map((req) => (
                  <li key={req} className="flex items-start gap-2">
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                    <span>{req}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                Live Host Tool Probe
              </div>
              <div className="mt-2 grid grid-cols-2 gap-1.5 font-mono text-[10px]">
                {infra.hostTools.map((t) => (
                  <div key={t.id} className="flex items-center justify-between rounded border border-white/6 bg-[#060809] px-2.5 py-1.5">
                    <span className="truncate text-zinc-300">{t.id}</span>
                    <span className={t.found ? "text-[#00e87b]" : "text-zinc-500"}>
                      {t.found ? "FOUND" : "MISSING"}
                    </span>
                  </div>
                ))}
              </div>
              <div className="mt-2 text-[11px] text-zinc-400">
                Setup contract documented in <code className="text-[#7ef7be]">XRAY_LAB_INFRASTRUCTURE.md</code>. You can still register authorized sessions and import real JSON observations from your own offline disposable emulator.
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Create Authorized Session + Sessions List */}
      <div className="grid gap-5 lg:grid-cols-[400px_1fr]">
        <form onSubmit={handleCreate} className="xray-card space-y-4 rounded-xl p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <Lock className="h-4 w-4 text-[#00e87b]" />
            Create Controlled Session
          </div>

          <div className="space-y-2.5">
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">Link Static APK (optional)</label>
              <select
                value={selectedApkId}
                onChange={(e) => onSelectApk(e.target.value)}
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100"
              >
                <option value="">None / External APK</option>
                {apkList.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.fileName} ({a.packageName ?? "unknown"})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">Link Investigation (optional)</label>
              <select
                value={selectedProjectId}
                onChange={(e) => setSelectedProjectId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100"
              >
                <option value="">None</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.targetType})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">Target Name</label>
              <input
                value={targetName}
                onChange={(e) => setTargetName(e.target.value)}
                placeholder="e.g. authorized-app-v1.apk"
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
              />
            </div>
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">Isolated Network Policy</label>
              <select
                value={networkMode}
                onChange={(e) => setNetworkMode(e.target.value as LabNetworkMode)}
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100"
              >
                <option value="airgapped">Airgapped (no outbound routing)</option>
                <option value="sinkhole-dns">Sinkhole DNS (log queries, block internet)</option>
                <option value="monitored-proxy">Monitored Proxy (isolated egress log)</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-400">CPU Cores ({cpuCores})</label>
                <input type="range" min={1} max={4} value={cpuCores} onChange={(e) => setCpuCores(Number(e.target.value))} className="mt-1 w-full accent-[#00e87b]" />
              </div>
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-400">Max Sec ({maxDurationSec}s)</label>
                <input type="range" min={15} max={300} step={15} value={maxDurationSec} onChange={(e) => setMaxDurationSec(Number(e.target.value))} className="mt-1 w-full accent-[#00e87b]" />
              </div>
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-400">RAM ({memoryMb} MB)</label>
                <input type="range" min={512} max={4096} step={512} value={memoryMb} onChange={(e) => setMemoryMb(Number(e.target.value))} className="mt-1 w-full accent-[#00e87b]" />
              </div>
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-400">Disk ({diskMb} MB)</label>
                <input type="range" min={512} max={8192} step={512} value={diskMb} onChange={(e) => setDiskMb(Number(e.target.value))} className="mt-1 w-full accent-[#00e87b]" />
              </div>
            </div>
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">Authorized Purpose Note</label>
              <input
                value={purposeNote}
                onChange={(e) => setPurposeNote(e.target.value)}
                placeholder="e.g. Defensive permission verification on our test build"
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-2 rounded-lg border border-white/8 bg-[#060809] p-3 text-[11px] text-zinc-300">
            <label className="flex items-start gap-2">
              <input type="checkbox" checked={chkOwner} onChange={(e) => setChkOwner(e.target.checked)} className="mt-0.5 accent-[#00e87b]" />
              <span>I own or have explicit written authorization to test this target.</span>
            </label>
            <label className="flex items-start gap-2">
              <input type="checkbox" checked={chkNoProd} onChange={(e) => setChkNoProd(e.target.checked)} className="mt-0.5 accent-[#00e87b]" />
              <span>No production accounts, credentials, or real user data will be used.</span>
            </label>
            <label className="flex items-start gap-2">
              <input type="checkbox" checked={chkNet} onChange={(e) => setChkNet(e.target.checked)} className="mt-0.5 accent-[#00e87b]" />
              <span>Isolated virtual network only (zero host file or credential mounts).</span>
            </label>
            <label className="flex items-start gap-2">
              <input type="checkbox" checked={chkDestroy} onChange={(e) => setChkDestroy(e.target.checked)} className="mt-0.5 accent-[#00e87b]" />
              <span>Disposable emulator environment must be destroyed after testing.</span>
            </label>
          </div>

          <button
            type="submit"
            disabled={creating || !canSubmit}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#00e87b] px-4 py-2.5 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {creating && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Log Authorized Lab Session
          </button>
        </form>

        {/* Session List & Detail Inspector */}
        <div className="space-y-4">
          <div className="xray-card rounded-xl p-4">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold text-zinc-100">
                Lab Sessions ({sessions.length})
              </h2>
            </div>
            {sessions.length === 0 ? (
              <div className="py-6 text-center text-xs text-zinc-500">
                No X-RAY LAB sessions logged yet. Create an authorized session on the left to test the integration workflow or import real offline emulator observations.
              </div>
            ) : (
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                {sessions.map((s) => (
                  <button
                    key={s.id}
                    onClick={() => setSelectedId(s.id)}
                    className={`rounded-lg border p-3 text-left transition ${
                      selectedId === s.id
                        ? "border-[#00e87b]/40 bg-[#00e87b]/10"
                        : "border-white/8 bg-[#060809] hover:border-white/20"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-zinc-100">{s.targetName}</span>
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[9px] uppercase ${
                          s.status === "blocked_no_infra"
                            ? "bg-amber-500/15 text-amber-300"
                            : s.status === "destroyed"
                            ? "bg-zinc-700/50 text-zinc-300"
                            : s.status === "imported"
                            ? "bg-sky-500/15 text-sky-300"
                            : "bg-[#00e87b]/15 text-[#66f5b0]"
                        }`}
                      >
                        {s.status}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-zinc-500">
                      {s.isolationPolicy.networkMode} · {s.resourceLimits.cpuCores}c/{s.resourceLimits.memoryMb}MB/{s.resourceLimits.maxDurationSec}s
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          {detail && (
            <div className="xray-card space-y-4 rounded-xl p-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/8 pb-4">
                <div>
                  <div className="font-mono text-[10px] text-zinc-500">{detail.session.id}</div>
                  <h3 className="font-display text-lg font-bold text-zinc-50">{detail.session.targetName}</h3>
                  <p className="mt-1 text-xs text-zinc-400">{detail.session.statusReason}</p>
                  <div className="mt-2 flex flex-wrap gap-2 font-mono text-[10px]">
                    <span className="rounded border border-white/10 bg-[#060809] px-2 py-0.5 text-zinc-300">
                      <ShieldCheck className="mr-1 inline h-3 w-3 text-[#00e87b]" />
                      Executed on App Server: NO
                    </span>
                    <span className="rounded border border-white/10 bg-[#060809] px-2 py-0.5 text-zinc-300">
                      <Cpu className="mr-1 inline h-3 w-3 text-sky-400" />
                      {detail.session.resourceLimits.cpuCores} CPU / {detail.session.resourceLimits.memoryMb} MB
                    </span>
                    <span className="rounded border border-white/10 bg-[#060809] px-2 py-0.5 text-zinc-300">
                      <Clock className="mr-1 inline h-3 w-3 text-amber-400" />
                      Max {detail.session.resourceLimits.maxDurationSec}s
                    </span>
                    <span className="rounded border border-white/10 bg-[#060809] px-2 py-0.5 text-zinc-300">
                      Destruction: {detail.session.destructionStatus}
                    </span>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => void handleStart()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/35 bg-amber-500/12 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/20"
                  >
                    <Play className="h-3.5 w-3.5" />
                    Dispatch to Runner
                  </button>
                  <button
                    onClick={() => setImportOpen((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-sky-400/35 bg-sky-500/12 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/20"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    Import Observations
                  </button>
                  <button
                    onClick={() => void handleDestroy()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/12 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Destroy Env
                  </button>
                  <button
                    onClick={() => void handleDelete(detail.session.id)}
                    title="Delete session record"
                    className="rounded-lg border border-white/10 px-2 py-1.5 text-zinc-400 hover:text-rose-300"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {importOpen && (
                <form onSubmit={handleImport} className="space-y-2 rounded-lg border border-sky-400/25 bg-sky-950/20 p-3">
                  <div className="text-xs font-semibold text-sky-200">
                    Import Real External Disposable-Emulator Observation JSON
                  </div>
                  <p className="text-[11px] text-zinc-400">
                    Paste structured observations exported from your own offline isolated Android emulator (see <code className="text-[#7ef7be]">XRAY_LAB_INFRASTRUCTURE.md</code>). Never fabricated.
                  </p>
                  <textarea
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                    rows={6}
                    placeholder='{"emulatorInfo":{"platform":"android-avd","networkMode":"sinkhole-dns"},"startup":[],"permissions":[],"dns":[]}'
                    className="w-full rounded-lg border border-white/10 bg-[#060809] p-2 font-mono text-[11px] text-zinc-100 focus:border-sky-400 focus:outline-none"
                  />
                  <div className="flex justify-end gap-2">
                    <button type="button" onClick={() => setImportOpen(false)} className="rounded px-3 py-1 text-xs text-zinc-400">
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={importing || !importText.trim()}
                      className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 disabled:opacity-40"
                    >
                      {importing ? "Importing…" : "Validate & Import"}
                    </button>
                  </div>
                </form>
              )}

              {/* Observation Tabs */}
              <div className="flex flex-wrap gap-1.5 border-b border-white/8 pb-2">
                {([
                  ["correlation", "Static vs Dynamic", ShieldAlert],
                  ["startup", `Startup (${obs?.startup.length ?? 0})`, Activity],
                  ["permissions", `Perms (${obs?.permissions.length ?? 0})`, KeyRound],
                  ["processes", `Processes (${obs?.processes.length ?? 0})`, Cpu],
                  ["files", `Files (${obs?.fileActivity.length ?? 0})`, HardDrive],
                  ["network", `Network (${obs?.network.length ?? 0})`, Network],
                  ["dns", `DNS (${obs?.dns.length ?? 0})`, Globe],
                  ["crashes", `Crashes (${obs?.crashes.length ?? 0})`, Bug],
                  ["errors", `Errors (${obs?.runtimeErrors.length ?? 0})`, FileWarning],
                  ["timeline", `Timeline (${obs?.timeline.length ?? 0})`, Database],
                  ["logs", `Session Logs (${detail.logs.length})`, Terminal],
                ] as const).map(([id, label, Icon]) => (
                  <button
                    key={id}
                    onClick={() => setObsTab(id)}
                    className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 font-mono text-[10px] transition ${
                      obsTab === id
                        ? "border-[#00e87b]/35 bg-[#00e87b]/12 text-[#66f5b0]"
                        : "border-white/6 bg-[#060809] text-zinc-400 hover:text-zinc-100"
                    }`}
                  >
                    <Icon className="h-3 w-3" />
                    {label}
                  </button>
                ))}
              </div>

              {/* Tab Content */}
              <div className="text-xs">
                {obsTab === "correlation" && (
                  <div className="space-y-3">
                    <p className="text-[11px] text-zinc-400">{detail.correlation.note}</p>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="rounded-lg border border-white/8 bg-[#060809] p-3">
                        <div className="font-mono text-[10px] uppercase text-[#66f5b0]">Permissions Correlation</div>
                        <div className="mt-2 space-y-1 text-[11px] text-zinc-300">
                          <div>Declared & Observed: <strong>{detail.correlation.permissions.declaredAndObserved.length}</strong></div>
                          <div>Declared Only (unseen at runtime): <strong>{detail.correlation.permissions.declaredOnly.length}</strong></div>
                          <div>Observed Without Declaration: <strong className="text-amber-300">{detail.correlation.permissions.observedWithoutDeclaration.length}</strong></div>
                        </div>
                      </div>
                      <div className="rounded-lg border border-white/8 bg-[#060809] p-3">
                        <div className="font-mono text-[10px] uppercase text-sky-300">Domains / Network Correlation</div>
                        <div className="mt-2 space-y-1 text-[11px] text-zinc-300">
                          <div>Static & Observed: <strong>{detail.correlation.networkDomains.staticAndObserved.length}</strong></div>
                          <div>Static Only: <strong>{detail.correlation.networkDomains.staticOnly.length}</strong></div>
                          <div>Runtime Only (not in static scan): <strong className="text-amber-300">{detail.correlation.networkDomains.observedOnlyRuntime.length}</strong></div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {obsTab === "logs" && (
                  <div className="max-h-72 space-y-1.5 overflow-y-auto rounded-lg border border-white/8 bg-[#060809] p-3 font-mono text-[10.5px]">
                    {detail.logs.map((l) => (
                      <div key={l.id} className="flex gap-2">
                        <span className="shrink-0 text-zinc-500">{l.timestamp.slice(11, 19)}</span>
                        <span className={`shrink-0 uppercase ${l.level === "security" ? "text-[#00e87b]" : l.level === "warn" ? "text-amber-400" : l.level === "error" ? "text-rose-400" : "text-sky-400"}`}>
                          [{l.level}]
                        </span>
                        <span className="text-zinc-300">{l.message}</span>
                      </div>
                    ))}
                  </div>
                )}

                {obsTab !== "correlation" && obsTab !== "logs" && !obs && (
                  <div className="rounded-lg border border-dashed border-white/10 p-6 text-center text-zinc-500">
                    No dynamic observations recorded for this session. Connect an isolated runner or import a real observation bundle from an offline disposable emulator.
                  </div>
                )}

                {obs && obsTab === "startup" && <SimpleJsonTable rows={obs.startup} />}
                {obs && obsTab === "permissions" && <SimpleJsonTable rows={obs.permissions} />}
                {obs && obsTab === "processes" && <SimpleJsonTable rows={obs.processes} />}
                {obs && obsTab === "files" && <SimpleJsonTable rows={obs.fileActivity} />}
                {obs && obsTab === "network" && <SimpleJsonTable rows={obs.network} />}
                {obs && obsTab === "dns" && <SimpleJsonTable rows={obs.dns} />}
                {obs && obsTab === "crashes" && <SimpleJsonTable rows={obs.crashes} />}
                {obs && obsTab === "errors" && <SimpleJsonTable rows={obs.runtimeErrors} />}
                {obs && obsTab === "timeline" && <SimpleJsonTable rows={obs.timeline} />}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function SimpleJsonTable({ rows }: { rows: Array<Record<string, unknown>> }) {
  if (!rows.length) {
    return <div className="rounded-lg border border-dashed border-white/10 p-4 text-center text-zinc-500">No events captured in this category.</div>;
  }
  const cols = Object.keys(rows[0]);
  return (
    <div className="max-h-72 overflow-auto rounded-lg border border-white/8">
      <table className="w-full text-left font-mono text-[10.5px]">
        <thead className="sticky top-0 bg-[#0b0e11] text-[9.5px] uppercase text-zinc-400">
          <tr>
            {cols.map((c) => (
              <th key={c} className="px-3 py-2">{c}</th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-white/6 bg-[#060809]">
          {rows.map((r, i) => (
            <tr key={i}>
              {cols.map((c) => (
                <td key={c} className="max-w-xs break-all px-3 py-1.5 text-zinc-300">
                  {Array.isArray(r[c]) ? (r[c] as unknown[]).join(", ") : String(r[c] ?? "—")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
