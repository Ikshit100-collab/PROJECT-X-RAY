import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Cpu,
  Download,
  FileText,
  History,
  RefreshCw,
  Save,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import { CopilotProviderPanel } from "../components/CopilotProviderPanel";
import { EmptyLabState, shortHash, StatusBadge } from "../components/ui";
import type {
  EngineStatusResponse,
  HistoryJobItem,
  ProjectSummary,
  UserProfile,
  WorkspaceProfile,
} from "../types";

export function ReportsCentrePage({
  projects,
  onOpenProject,
}: {
  projects: ProjectSummary[];
  onOpenProject: (id: string) => void;
}) {
  return (
    <div className="mx-auto max-w-6xl space-y-6 xray-enter">
      <div>
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
          Deliverables & Export
        </div>
        <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
          Reports Centre
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Download verifiable Markdown and JSON intelligence reports containing SHA-256 digests, Evidence IDs, findings, and recorded limitations.
        </p>
      </div>

      {projects.length === 0 ? (
        <EmptyLabState
          icon={<FileText className="h-5 w-5" />}
          title="No reports available yet"
          description="Complete an analysis scan on any file, folder, binary, or APK to generate downloadable Evidence-backed reports."
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {projects.map((p) => (
            <div key={p.id} className="xray-card xray-card-hover rounded-xl p-5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <button
                    onClick={() => onOpenProject(p.id)}
                    className="truncate font-display text-sm font-semibold text-zinc-100 hover:text-[#00e87b]"
                  >
                    {p.name}
                  </button>
                  <div className="mt-1 font-mono text-[11px] text-zinc-500">
                    {p.targetType.toUpperCase()} • {shortHash(p.primarySha256)}
                  </div>
                </div>
                <span className="rounded border border-white/10 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-400">
                  {p.evidenceCount} EV
                </span>
              </div>
              <div className="mt-3 flex gap-4 text-xs text-zinc-400">
                <span>{p.findingCount} findings</span>
                <span>{p.openUnknownCount} open unknowns</span>
              </div>
              <div className="mt-4 flex gap-2 border-t border-white/8 pt-3.5">
                <a
                  href={api.reportUrl(p.id, "markdown")}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-[#00e87b]/12 border border-[#00e87b]/30 py-2 text-xs font-medium text-[#66f5b0] transition hover:bg-[#00e87b]/20"
                >
                  <Download className="h-3.5 w-3.5" />
                  Markdown (.md)
                </a>
                <a
                  href={api.reportUrl(p.id, "json")}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 py-2 text-xs font-medium text-zinc-200 transition hover:border-white/25"
                >
                  <Download className="h-3.5 w-3.5" />
                  Evidence (.json)
                </a>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function HistoryPage({
  onOpenEvidence,
  onOpenProject,
}: {
  onOpenEvidence: (id: string) => void;
  onOpenProject: (id: string) => void;
}) {
  const [jobs, setJobs] = useState<HistoryJobItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("all");

  useEffect(() => {
    void api.history().then((r) => setJobs(r.jobs)).catch(() => {});
  }, []);

  const filtered = jobs.filter((j) => statusFilter === "all" || j.status === statusFilter);

  return (
    <div className="mx-auto max-w-6xl space-y-5 xray-enter">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Audit Trail
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Analysis History
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Complete chronological log of every executed REA analysis job.
          </p>
        </div>
        <div className="flex gap-1.5">
          {["all", "completed", "running", "failed", "queued"].map((s) => (
            <button
              key={s}
              onClick={() => setStatusFilter(s)}
              className={`rounded-lg border px-2.5 py-1 font-mono text-[10px] uppercase ${
                statusFilter === s
                  ? "border-[#00e87b]/40 bg-[#00e87b]/15 text-[#66f5b0]"
                  : "border-white/8 bg-zinc-900 text-zinc-400 hover:text-zinc-100"
              }`}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyLabState
          icon={<History className="h-5 w-5" />}
          title="No job history matches this filter"
          description="Executed scans and re-run tool jobs are logged here permanently in SQLite."
        />
      ) : (
        <div className="xray-card overflow-hidden rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/8 bg-[#0b0e11] font-mono text-[10px] uppercase tracking-wider text-zinc-400">
              <tr>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Project</th>
                <th className="px-4 py-3">REA Tool</th>
                <th className="px-4 py-3">Duration</th>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/6">
              {filtered.map((j) => (
                <tr key={j.id} className="hover:bg-white/[0.02]">
                  <td className="px-4 py-3">
                    <StatusBadge status={j.status} />
                  </td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => onOpenProject(j.projectId)}
                      className="font-medium text-zinc-200 hover:text-[#00e87b]"
                    >
                      {j.projectName}
                    </button>
                  </td>
                  <td className="px-4 py-3 font-mono text-zinc-300">{j.toolName}</td>
                  <td className="px-4 py-3 font-mono text-zinc-500">
                    {j.durationMs !== null ? `${j.durationMs} ms` : "—"}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-zinc-500">
                    {new Date(j.createdAt).toLocaleString()}
                  </td>
                  <td className="px-4 py-3">
                    {j.evidenceId ? (
                      <button
                        onClick={() => onOpenEvidence(j.evidenceId!)}
                        className="rounded border border-[#00e87b]/25 bg-[#00e87b]/10 px-2 py-0.5 font-mono text-[10px] text-[#66f5b0]"
                      >
                        Inspect
                      </button>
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
  );
}

export function SettingsPage({
  engine,
  engineLoading,
  onRefreshEngine,
  currentUser,
  onOpenAuth,
  onLogout,
  onToast,
}: {
  engine: EngineStatusResponse | null;
  engineLoading: boolean;
  onRefreshEngine: () => void;
  currentUser: UserProfile | null;
  onOpenAuth: () => void;
  onLogout: () => void;
  onToast: (kind: "ok" | "err", text: string) => void;
}) {
  const [profile, setProfile] = useState<WorkspaceProfile>({
    displayName: "Local Lab Operator",
    email: "operator@local.xray",
    role: "Lead Researcher",
    organization: "Project X-Ray Lab",
    retentionDays: 90,
  });
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    void api.getProfile().then(setProfile).catch(() => {});
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const saved = await api.saveProfile(profile);
      setProfile(saved);
      onToast("ok", "Operator profile saved to local database.");
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to save settings.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6 xray-enter">
      <div>
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
          Configuration & Diagnostics
        </div>
        <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
          Settings & Operator Profile
        </h1>
      </div>

      {/* Auth session status */}
      <div className="xray-card flex flex-wrap items-center justify-between gap-4 rounded-xl p-5">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#00e87b]/30 bg-[#00e87b]/10 text-[#00e87b]">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold text-zinc-100">
              {currentUser ? currentUser.displayName : "Local Single-User Lab Mode"}
            </div>
            <div className="font-mono text-[11px] text-zinc-500">
              {currentUser
                ? `${currentUser.email} • ${currentUser.organization}`
                : "Sign in or register to unlock multi-user isolation, RBAC, saved reports, and audit logs."}
            </div>
          </div>
        </div>
        {currentUser ? (
          <button
            onClick={onLogout}
            className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
          >
            Sign Out
          </button>
        ) : (
          <button
            onClick={onOpenAuth}
            className="rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/10 px-4 py-2 text-xs font-medium text-[#66f5b0] hover:bg-[#00e87b]/20"
          >
            Sign In / Register
          </button>
        )}
      </div>

      <MultiUserSecurityPanel currentUser={currentUser} onToast={onToast} />

      <CopilotProviderPanel onToast={onToast} />

      {/* Operator profile form */}
      <form onSubmit={handleSave} className="xray-card space-y-4 rounded-xl p-5">
        <h2 className="font-display text-sm font-semibold text-zinc-100">Workspace Profile</h2>
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="block font-mono text-[10px] uppercase text-zinc-400">Display Name</label>
            <input
              value={profile.displayName}
              onChange={(e) => setProfile({ ...profile, displayName: e.target.value })}
              className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 focus:border-[#00e87b] focus:outline-none"
            />
          </div>
          <div>
            <label className="block font-mono text-[10px] uppercase text-zinc-400">Email</label>
            <input
              value={profile.email}
              onChange={(e) => setProfile({ ...profile, email: e.target.value })}
              className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 focus:border-[#00e87b] focus:outline-none"
            />
          </div>
          <div>
            <label className="block font-mono text-[10px] uppercase text-zinc-400">Role</label>
            <input
              value={profile.role}
              onChange={(e) => setProfile({ ...profile, role: e.target.value })}
              className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 focus:border-[#00e87b] focus:outline-none"
            />
          </div>
          <div>
            <label className="block font-mono text-[10px] uppercase text-zinc-400">Organization</label>
            <input
              value={profile.organization}
              onChange={(e) => setProfile({ ...profile, organization: e.target.value })}
              className="mt-1 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 focus:border-[#00e87b] focus:outline-none"
            />
          </div>
        </div>
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] hover:bg-[#33f096]"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? "Saving..." : "Save Profile"}
          </button>
        </div>
      </form>

      {/* Engine Health & Providers */}
      <div className="xray-card space-y-4 rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-[#00e87b]" />
            <h2 className="font-display text-sm font-semibold text-zinc-100">
              REA Engine Health & External Providers
            </h2>
          </div>
          <button
            onClick={onRefreshEngine}
            disabled={engineLoading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-[#00e87b]/40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${engineLoading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {engine && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-lg border border-white/8 bg-[#060809] p-3.5">
                <div className="font-mono text-[10px] uppercase text-zinc-500">Connection</div>
                <div className={`mt-1.5 inline-flex items-center gap-1.5 font-mono text-sm font-semibold ${engine.connected ? "text-[#00e87b]" : "text-rose-400"}`}>
                  {engine.connected ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
                  {engine.connected ? `Connected (v${engine.serverVersion})` : "Offline"}
                </div>
              </div>
              <div className="rounded-lg border border-white/8 bg-[#060809] p-3.5">
                <div className="font-mono text-[10px] uppercase text-zinc-500">Tools Ready</div>
                <div className="mt-1.5 font-mono text-sm font-semibold text-zinc-100">
                  {engine.toolTotals.availableNow} / {engine.toolTotals.total}
                </div>
              </div>
              <div className="rounded-lg border border-white/8 bg-[#060809] p-3.5">
                <div className="font-mono text-[10px] uppercase text-zinc-500">Copilot Mode</div>
                <div className="mt-1.5 font-mono text-sm font-semibold uppercase text-zinc-100">
                  {engine.copilot.provider}
                </div>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              {engine.providers.map((p) => (
                <div key={p.id} className="rounded-lg border border-white/8 bg-[#060809] p-3.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-zinc-100">{p.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 font-mono text-[10px] uppercase ${
                        p.status === "available"
                          ? "bg-[#00e87b]/15 text-[#66f5b0]"
                          : "bg-amber-500/15 text-amber-300"
                      }`}
                    >
                      {p.code ?? p.status}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-zinc-400">{p.reason}</p>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function MultiUserSecurityPanel({
  currentUser,
  onToast,
}: {
  currentUser: UserProfile | null;
  onToast: (kind: "ok" | "err", text: string) => void;
}) {
  const [migrations, setMigrations] = useState<Array<{ version: number; name: string; appliedAt: string }>>([]);
  const [auditLogs, setAuditLogs] = useState<Array<{ id: string; action: string; resourceType: string; userEmail: string | null; detail: string; createdAt: string }>>([]);

  useEffect(() => {
    void fetch("/api/migrations")
      .then((r) => r.json())
      .then((d: { migrations?: typeof migrations }) => setMigrations(d.migrations ?? []))
      .catch(() => {});

    if (currentUser) {
      const token = localStorage.getItem("xray_session_token");
      void fetch("/api/audit-logs", {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
        .then((r) => (r.ok ? r.json() : { logs: [] }))
        .then((d: { logs?: typeof auditLogs }) => setAuditLogs(d.logs ?? []))
        .catch(() => {});
    } else {
      setAuditLogs([]);
    }
  }, [currentUser]);

  const handleDeleteOwnData = async () => {
    if (!currentUser) return;
    if (!window.confirm("Delete all of your investigations and saved reports? This cannot be undone.")) return;
    const token = localStorage.getItem("xray_session_token");
    const res = await fetch("/api/user/data", {
      method: "DELETE",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (res.ok) onToast("ok", "Your owned investigations and saved reports have been deleted.");
    else onToast("err", "Failed to delete user data.");
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="xray-card rounded-xl p-5 space-y-3">
        <div className="font-display text-sm font-semibold text-zinc-100">
          Database Schema Migrations ({migrations.length})
        </div>
        <div className="space-y-1.5 font-mono text-[11px]">
          {migrations.map((m) => (
            <div key={m.version} className="flex justify-between rounded bg-[#060809] px-3 py-2 text-zinc-300">
              <span className="text-[#66f5b0]">v{m.version} • {m.name}</span>
              <span className="text-zinc-500">{new Date(m.appliedAt).toLocaleDateString()}</span>
            </div>
          ))}
        </div>
        {currentUser && (
          <button
            onClick={() => void handleDeleteOwnData()}
            className="mt-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
          >
            Delete My Investigations & Reports
          </button>
        )}
      </div>

      <div className="xray-card rounded-xl p-5 space-y-3">
        <div className="font-display text-sm font-semibold text-zinc-100">
          Security Audit Log {currentUser ? `(${auditLogs.length})` : "(Sign in to view)"}
        </div>
        <div className="max-h-56 space-y-1.5 overflow-auto font-mono text-[11px]">
          {!currentUser ? (
            <div className="text-xs text-zinc-500">Sign in to inspect your personal audit trail (or all logs as Administrator).</div>
          ) : auditLogs.length === 0 ? (
            <div className="text-xs text-zinc-500">No audit events recorded yet.</div>
          ) : (
            auditLogs.slice(0, 20).map((l) => (
              <div key={l.id} className="rounded bg-[#060809] px-3 py-1.5">
                <div className="flex justify-between text-[#66f5b0]">
                  <span>{l.action}</span>
                  <span className="text-zinc-500">{new Date(l.createdAt).toLocaleTimeString()}</span>
                </div>
                <div className="text-[10px] text-zinc-400">
                  {l.resourceType} {l.userEmail ? `• ${l.userEmail}` : ""} {l.detail ? `• ${l.detail}` : ""}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
