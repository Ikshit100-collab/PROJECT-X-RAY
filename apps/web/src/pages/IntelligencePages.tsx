import React, { useEffect, useRef, useState } from "react";
import {
  Binary,
  BookOpen,
  ChevronRight,
  Copy,
  FileCode,
  KeyRound,
  Layers,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Upload,
} from "lucide-react";
import { api } from "../api";
import {
  EmptyLabState,
  formatBytes,
  HonestProviderBanner,
  SEVERITY_STYLES,
  shortHash,
} from "../components/ui";
import type {
  ApkAnalysisDetail,
  ApkAnalysisSummary,
  EngineStatusResponse,
  LibraryIntelligenceItem,
  PermissionIntelligenceResponse,
  ProjectSummary,
  StringIntelligenceResponse,
} from "../types";

type ApkTab = "overview" | "manifest" | "components" | "permissions" | "network" | "signing" | "structure";

export function ApkWorkspacePage({
  projects,
  engine,
  onOpenProject,
  onNewScan,
  onOpenPermissions,
  onOpenSettings,
}: {
  projects: ProjectSummary[];
  engine: EngineStatusResponse | null;
  onOpenProject: (id: string) => void;
  onNewScan: () => void;
  onOpenPermissions: () => void;
  onOpenSettings: () => void;
}) {
  const [analyses, setAnalyses] = useState<ApkAnalysisSummary[]>([]);
  const [selected, setSelected] = useState<ApkAnalysisDetail | null>(null);
  const [tab, setTab] = useState<ApkTab>("overview");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const loadList = async (selectId?: string) => {
    try {
      const res = await api.listApkAnalyses();
      setAnalyses(res.analyses);
      const targetId = selectId ?? (selected ? selected.id : res.analyses[0]?.id);
      if (targetId) {
        setSelected(await api.getApkAnalysis(targetId));
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadList();
  }, []);

  const handleUploadApk = async (file: File) => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.analyzeApkUpload(file);
      setSelected(res.result);
      setTab("overview");
      await loadList(res.result.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "APK analysis failed.");
    } finally {
      setBusy(false);
    }
  };

  const allComponents = selected
    ? [
        ...selected.components.activities,
        ...selected.components.activityAliases,
        ...selected.components.services,
        ...selected.components.receivers,
        ...selected.components.providers,
      ]
    : [];

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Core Offline APK Engine
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            APK Intelligence Workspace
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Offline ZIP/AXML/ARSC/X.509 analyzer — extracts metadata, icon, manifest, components, permissions, network security, and certs without executing the APK.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={onOpenPermissions}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-[#00e87b]/40"
          >
            <KeyRound className="h-3.5 w-3.5 text-[#00e87b]" />
            Cross-App Perms
          </button>
          <input
            ref={fileRef}
            type="file"
            accept=".apk,.aab,.zip"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void handleUploadApk(f);
              e.target.value = "";
            }}
          />
          <button
            disabled={busy}
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:opacity-50"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
            {busy ? "Analyzing APK..." : "Upload & Analyze APK"}
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[270px_1fr]">
        {/* Saved APK analyses list */}
        <div className="xray-card flex max-h-[calc(100vh-11rem)] flex-col rounded-xl p-3.5">
          <div className="mb-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            Analyzed APKs ({analyses.length})
          </div>
          <div className="flex-1 space-y-1.5 overflow-y-auto pr-1">
            {analyses.map((a) => (
              <button
                key={a.id}
                onClick={async () => {
                  setSelected(await api.getApkAnalysis(a.id));
                  setTab("overview");
                }}
                className={`w-full rounded-lg border p-2.5 text-left transition ${
                  selected?.id === a.id
                    ? "border-[#00e87b]/35 bg-[#00e87b]/10"
                    : "border-transparent bg-[#060809] hover:border-white/12"
                }`}
              >
                <div className="truncate text-xs font-semibold text-zinc-100">
                  {a.appLabel || a.fileName}
                </div>
                <div className="mt-0.5 truncate font-mono text-[10px] text-[#66f5b0]">
                  {a.packageName || "unknown package"}
                </div>
                <div className="mt-1 flex gap-2 font-mono text-[10px] text-zinc-500">
                  <span>{a.permissionCount} perms</span>
                  <span>{a.componentCount} comps</span>
                  <span>{a.findingCount} fnd</span>
                </div>
              </button>
            ))}
            {analyses.length === 0 && (
              <div className="py-8 text-center text-xs text-zinc-500">No APKs analyzed yet.</div>
            )}
          </div>
        </div>

        {/* Selected APK workspace */}
        <div className="min-w-0 space-y-4">
          {!selected ? (
            <EmptyLabState
              icon={<Smartphone className="h-5 w-5" />}
              title="Upload an Android APK to inspect"
              description="The built-in offline APK Intelligence Engine validates ZIP integrity, calculates SHA-256 & SHA-1 hashes, decodes binary AndroidManifest.xml, resolves icons, inspects network security configs, certificates, DEX files, and native .so libraries."
              ctaLabel="Upload & Analyze APK"
              onCta={() => fileRef.current?.click()}
            />
          ) : (
            <>
              {/* Header card w/ real icon */}
              <div className="xray-card rounded-xl p-5">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="flex items-start gap-4">
                    <div className="flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-white/10 bg-[#060809]">
                      {selected.app.icon.dataUri ? (
                        <img
                          src={selected.app.icon.dataUri}
                          alt={selected.app.label ?? "APK icon"}
                          className="h-full w-full object-contain"
                        />
                      ) : (
                        <Smartphone className="h-6 w-6 text-[#00e87b]" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <h2 className="font-display text-lg font-bold text-zinc-50">
                        {selected.app.label || selected.file.name}
                      </h2>
                      <div className="font-mono text-xs text-[#66f5b0]">
                        {selected.app.packageName ?? "package unknown"}
                        {selected.app.versionName ? ` • v${selected.app.versionName}` : ""}
                        {selected.app.versionCode !== null ? ` (${selected.app.versionCode})` : ""}
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[10px] text-zinc-400">
                        <span>minSdk: {selected.app.minSdkVersion ?? "—"}</span>
                        <span>targetSdk: {selected.app.targetSdkVersion ?? "—"}</span>
                        <span>compileSdk: {selected.app.compileSdkVersion ?? "—"}</span>
                        <span>{formatBytes(selected.file.sizeBytes)}</span>
                        <span>{selected.durationMs} ms</span>
                      </div>
                    </div>
                  </div>
                  <div className="space-y-1 text-right font-mono text-[10px] text-zinc-500">
                    <button
                      onClick={() => void navigator.clipboard.writeText(selected.file.sha256)}
                      className="inline-flex items-center gap-1 hover:text-[#00e87b]"
                    >
                      SHA-256: {shortHash(selected.file.sha256)} <Copy className="h-3 w-3" />
                    </button>
                    <br />
                    <button
                      onClick={() => void navigator.clipboard.writeText(selected.file.sha1)}
                      className="inline-flex items-center gap-1 hover:text-[#00e87b]"
                    >
                      SHA-1: {shortHash(selected.file.sha1)} <Copy className="h-3 w-3" />
                    </button>
                  </div>
                </div>

                {/* Tabs */}
                <div className="mt-4 flex flex-wrap gap-1 border-t border-white/8 pt-3">
                  {[
                    { id: "overview" as ApkTab, label: `Overview (${selected.findings.length})`, icon: ShieldAlert },
                    { id: "manifest" as ApkTab, label: "Manifest XML", icon: FileCode },
                    { id: "components" as ApkTab, label: `Components (${selected.components.totals.all})`, icon: Layers },
                    { id: "permissions" as ApkTab, label: `Permissions (${selected.permissions.length})`, icon: KeyRound },
                    { id: "network" as ApkTab, label: "Network Security", icon: ShieldCheck },
                    { id: "signing" as ApkTab, label: `Certificates (${selected.signing.certificates.length})`, icon: ShieldCheck },
                    { id: "structure" as ApkTab, label: `Structure (${selected.structure.totalEntries})`, icon: Binary },
                  ].map((t) => {
                    const Icon = t.icon;
                    return (
                      <button
                        key={t.id}
                        onClick={() => setTab(t.id)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                          tab === t.id
                            ? "border-[#00e87b]/35 bg-[#00e87b]/12 text-[#66f5b0]"
                            : "border-transparent text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100"
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5" />
                        {t.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {tab === "overview" && (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {[
                      ["Debuggable", selected.app.debuggable === true ? "TRUE (RISK)" : selected.app.debuggable === false ? "false" : "unset"],
                      ["Allow Backup", selected.app.allowBackup === true ? "true" : selected.app.allowBackup === false ? "false" : "unset"],
                      ["Cleartext Traffic", selected.app.usesCleartextTraffic === true ? "TRUE (RISK)" : selected.app.usesCleartextTraffic === false ? "false" : "unset"],
                      ["Exported No-Perm", String(selected.components.totals.exportedWithoutPermission)],
                    ].map(([k, v]) => (
                      <div key={k} className="xray-card rounded-xl p-3.5">
                        <div className="font-mono text-[10px] uppercase text-zinc-500">{k}</div>
                        <div className={`mt-1 font-mono text-sm font-semibold ${String(v).includes("RISK") ? "text-rose-400" : "text-zinc-100"}`}>
                          {v}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="space-y-2.5">
                    {selected.findings.map((f) => (
                      <div key={f.id} className="xray-card rounded-xl p-4">
                        <div className="flex items-center gap-2">
                          <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.info}`}>
                            {f.severity}
                          </span>
                          <span className="font-mono text-[11px] text-zinc-500">{f.location}</span>
                        </div>
                        <div className="mt-1.5 text-sm font-semibold text-zinc-100">{f.title}</div>
                        <p className="mt-1 text-xs text-zinc-300">{f.observation}</p>
                        <p className="mt-1.5 text-xs text-[#66f5b0]/90">Remediation: {f.remediation}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {tab === "manifest" && (
                <div className="xray-card rounded-xl p-5">
                  <div className="mb-3 flex items-center justify-between">
                    <span className="font-mono text-xs text-zinc-300">
                      AndroidManifest.xml ({selected.manifest.format})
                    </span>
                  </div>
                  <pre className="max-h-[34rem] overflow-auto rounded-lg border border-white/8 bg-[#050708] p-4 font-mono text-[11px] leading-relaxed text-[#b9f7da]">
                    {selected.manifest.rawXml || "Manifest XML could not be decoded."}
                  </pre>
                </div>
              )}

              {tab === "components" && (
                <div className="xray-card overflow-hidden rounded-xl">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/8 bg-[#0b0e11] font-mono text-[10px] uppercase text-zinc-400">
                      <tr>
                        <th className="px-4 py-3">Kind</th>
                        <th className="px-4 py-3">Component Name</th>
                        <th className="px-4 py-3">Exported</th>
                        <th className="px-4 py-3">Permission / Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/6 font-mono text-[11px]">
                      {allComponents.map((c, i) => (
                        <tr key={i} className="hover:bg-white/[0.02]">
                          <td className="px-4 py-2.5 uppercase text-zinc-400">{c.kind}</td>
                          <td className="break-all px-4 py-2.5 text-zinc-100">{c.name}</td>
                          <td className="px-4 py-2.5">
                            <span className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${
                              c.exported ? "border-amber-500/30 bg-amber-500/12 text-amber-300" : "border-white/10 bg-zinc-900 text-zinc-400"
                            }`}>
                              {c.exported ? "true" : "false"}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 text-zinc-400">
                            {c.permission || c.authorities || (c.securityFlags.length ? c.securityFlags.join(", ") : "—")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {tab === "permissions" && (
                <div className="xray-card overflow-hidden rounded-xl">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-white/8 bg-[#0b0e11] font-mono text-[10px] uppercase text-zinc-400">
                      <tr>
                        <th className="px-4 py-3">Risk</th>
                        <th className="px-4 py-3">Permission</th>
                        <th className="px-4 py-3">Description</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/6">
                      {selected.permissions.map((p, i) => (
                        <tr key={i} className="hover:bg-white/[0.02]">
                          <td className="px-4 py-2.5">
                            <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                              p.riskLevel === "dangerous"
                                ? "border-rose-500/30 bg-rose-500/12 text-rose-300"
                                : p.riskLevel === "normal"
                                  ? "border-[#00e87b]/30 bg-[#00e87b]/10 text-[#66f5b0]"
                                  : "border-white/10 bg-zinc-900 text-zinc-400"
                            }`}>
                              {p.riskLevel}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 font-mono text-zinc-100">{p.name}</td>
                          <td className="px-4 py-2.5 text-zinc-400">{p.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {tab === "network" && (
                <div className="xray-card space-y-4 rounded-xl p-5">
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="rounded-lg border border-white/8 bg-[#060809] p-3">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Config File</div>
                      <div className="mt-1 font-mono text-xs text-zinc-100">{selected.networkSecurity.configPath ?? "Not present"}</div>
                    </div>
                    <div className="rounded-lg border border-white/8 bg-[#060809] p-3">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Trusts User CAs</div>
                      <div className={`mt-1 font-mono text-xs font-semibold ${selected.networkSecurity.trustsUserCertificates ? "text-amber-300" : "text-[#00e87b]"}`}>
                        {selected.networkSecurity.trustsUserCertificates ? "YES" : "NO"}
                      </div>
                    </div>
                    <div className="rounded-lg border border-white/8 bg-[#060809] p-3">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Cleartext Base</div>
                      <div className="mt-1 font-mono text-xs text-zinc-100">
                        {selected.networkSecurity.baseCleartextPermitted === null ? "default" : String(selected.networkSecurity.baseCleartextPermitted)}
                      </div>
                    </div>
                  </div>
                  {selected.networkSecurity.rawXml && (
                    <pre className="max-h-80 overflow-auto rounded-lg border border-white/8 bg-[#050708] p-4 font-mono text-[11px] text-[#b9f7da]">
                      {selected.networkSecurity.rawXml}
                    </pre>
                  )}
                </div>
              )}

              {tab === "signing" && (
                <div className="xray-card space-y-3 rounded-xl p-5">
                  <div className="text-xs text-zinc-400">
                    Schemes detected:{" "}
                    <span className="font-mono text-[#66f5b0]">
                      {selected.signing.schemes.length ? selected.signing.schemes.join(", ") : "None"}
                    </span>
                  </div>
                  <p className="text-xs text-zinc-500">{selected.signing.verificationNote}</p>
                  {selected.signing.certificates.map((cert, i) => (
                    <div key={i} className="rounded-lg border border-white/8 bg-[#060809] p-4 font-mono text-[11px] space-y-1">
                      <div className="text-[#00e87b]">Scheme: {cert.scheme}</div>
                      {cert.subject && <div className="text-zinc-200">Subject: {cert.subject}</div>}
                      {cert.issuer && <div className="text-zinc-400">Issuer: {cert.issuer}</div>}
                      {cert.sha256 && <div className="text-zinc-300">SHA-256: {cert.sha256}</div>}
                      {cert.validFrom && <div className="text-zinc-500">Valid: {cert.validFrom} → {cert.validTo}</div>}
                    </div>
                  ))}
                </div>
              )}

              {tab === "structure" && (
                <div className="space-y-4">
                  <div className="grid gap-3 sm:grid-cols-4">
                    <div className="xray-card rounded-xl p-3.5">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Total Entries</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-zinc-100">{selected.structure.totalEntries}</div>
                    </div>
                    <div className="xray-card rounded-xl p-3.5">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">DEX Files</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-[#00e87b]">{selected.structure.dexFiles.length}</div>
                    </div>
                    <div className="xray-card rounded-xl p-3.5">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">Native ABIs</div>
                      <div className="mt-1 font-mono text-xs text-zinc-100">{selected.structure.nativeAbis.join(", ") || "None"}</div>
                    </div>
                    <div className="xray-card rounded-xl p-3.5">
                      <div className="font-mono text-[10px] uppercase text-zinc-500">resources.arsc</div>
                      <div className="mt-1 font-mono text-xs text-zinc-100">{selected.structure.hasResourcesArsc ? "Present" : "Absent"}</div>
                    </div>
                  </div>
                  <div className="xray-card overflow-hidden rounded-xl">
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="border-b border-white/8 bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
                        <tr>
                          <th className="px-4 py-2.5">Category</th>
                          <th className="px-4 py-2.5">Path</th>
                          <th className="px-4 py-2.5 text-right">Size</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {selected.structure.largestEntries.map((e, i) => (
                          <tr key={i} className="hover:bg-white/[0.02]">
                            <td className="px-4 py-2 uppercase text-[#66f5b0]">{e.category}</td>
                            <td className="break-all px-4 py-2 text-zinc-200">{e.path}</td>
                            <td className="px-4 py-2 text-right text-zinc-400">{formatBytes(e.uncompressedSize)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export function PermissionsPage({
  onOpenEvidence,
  onOpenSettings,
}: {
  onOpenEvidence: (id: string) => void;
  onOpenSettings: () => void;
}) {
  const [data, setData] = useState<PermissionIntelligenceResponse | null>(null);

  useEffect(() => {
    void api.permissionsIntel().then(setData).catch(() => {});
  }, []);

  return (
    <div className="mx-auto max-w-6xl space-y-6 xray-enter">
      <div>
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
          Capability & Risk Audit
        </div>
        <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
          Permission Analysis
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Tracks real <code className="text-[#00e87b]">android.permission.*</code> observations extracted from scanned targets without fabricating manifest entries.
        </p>
      </div>

      {data && (!data.jadxInstalled || !data.apktoolInstalled) && (
        <HonestProviderBanner
          title="Binary AndroidManifest.xml decoding is currently unavailable"
          detail={data.note}
          actionLabel="Engine Health"
          onAction={onOpenSettings}
        />
      )}

      {data && data.detectedPermissions.length === 0 ? (
        <EmptyLabState
          icon={<ShieldAlert className="h-5 w-5" />}
          title="No Android permission strings observed yet"
          description="None of the scanned Evidence records currently contain android.permission.* declarations. Upload an APK (or install APKTool/JADX for full decoded manifest inspection)."
        />
      ) : (
        <div className="xray-card overflow-hidden rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/8 bg-zinc-950/70 font-mono text-[10px] uppercase tracking-wider text-zinc-400">
              <tr>
                <th className="px-4 py-3">Permission</th>
                <th className="px-4 py-3">Project</th>
                <th className="px-4 py-3">Risk Note</th>
                <th className="px-4 py-3">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/6">
              {data?.detectedPermissions.map((item, i) => (
                <tr key={i} className="hover:bg-white/[0.02]">
                  <td className="px-4 py-3 font-mono text-[#66f5b0]">{item.permission}</td>
                  <td className="px-4 py-3 text-zinc-300">{item.projectName}</td>
                  <td className="px-4 py-3 text-zinc-400">{item.riskNote}</td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => onOpenEvidence(item.evidenceId)}
                      className="rounded border border-[#00e87b]/25 bg-[#00e87b]/10 px-2 py-0.5 font-mono text-[10px] text-[#66f5b0]"
                    >
                      {item.evidenceId.slice(0, 12)}…
                    </button>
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

export function BinaryWorkspacePage({
  projects,
  engine,
  onOpenProject,
  onNewScan,
  onOpenSettings,
}: {
  projects: ProjectSummary[];
  engine: EngineStatusResponse | null;
  onOpenProject: (id: string) => void;
  onNewScan: () => void;
  onOpenSettings: () => void;
}) {
  const binaryProjects = projects.filter((p) =>
    ["pe", "elf", "dotnet", "wasm", "file"].includes(p.targetType)
  );
  const ghidraReady = engine?.providers.find((p) => p.id === "ghidra")?.status === "available";
  const idaReady = engine?.providers.find((p) => p.id === "ida")?.status === "available";

  return (
    <div className="mx-auto max-w-6xl space-y-6 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Native Analysis Module
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Binary Explorer
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Static PE/ELF hardening, import tables, compiler/toolchain markers, entropy profiles, and exposure checks.
          </p>
        </div>
        <button
          onClick={onNewScan}
          className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096]"
        >
          <Upload className="h-3.5 w-3.5" />
          Upload Binary
        </button>
      </header>

      {!ghidraReady && !idaReady && (
        <HonestProviderBanner
          title="Function-level pseudocode decompilation requires Ghidra or IDA"
          detail="Binary hardening (ASLR/NX/CFG), PE imports/imphash, toolchain fingerprinting, entropy, and string extraction work natively right now. Install JDK 25+ & Ghidra 12.2+ (GHIDRA_INSTALL_DIR) for full decompilation."
          actionLabel="View Providers"
          onAction={onOpenSettings}
        />
      )}

      {binaryProjects.length === 0 ? (
        <EmptyLabState
          icon={<Binary className="h-5 w-5" />}
          title="No native binaries scanned yet"
          description="Upload an authorized Windows .exe/.dll, Linux ELF, .wasm, or unknown binary file to inspect hardening flags, imports, entropy, and strings."
          ctaLabel="Analyze a Binary"
          onCta={onNewScan}
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {binaryProjects.map((p) => (
            <button
              key={p.id}
              onClick={() => onOpenProject(p.id)}
              className="xray-card xray-card-hover flex items-center justify-between rounded-xl p-4 text-left"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <Binary className="h-4 w-4 text-[#00e87b]" />
                  <span className="truncate font-medium text-zinc-100">{p.name}</span>
                  <span className="rounded border border-white/10 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-300">
                    {p.targetType}
                  </span>
                </div>
                <div className="mt-1.5 flex items-center gap-3 font-mono text-[11px] text-zinc-500">
                  <span>{shortHash(p.primarySha256)}</span>
                  <span>{p.evidenceCount} ev</span>
                  <span>{p.findingCount} fnd</span>
                </div>
              </div>
              <ChevronRight className="h-4 w-4 text-zinc-500" />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function LibraryIntelligencePage({
  onOpenEvidence,
}: {
  onOpenEvidence: (id: string) => void;
}) {
  const [items, setItems] = useState<LibraryIntelligenceItem[]>([]);

  useEffect(() => {
    void api.librariesIntel().then((r) => setItems(r.items)).catch(() => {});
  }, []);

  return (
    <div className="mx-auto max-w-6xl space-y-6 xray-enter">
      <div>
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
          Dependency & Import Surface
        </div>
        <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
          Library Intelligence
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Observed PE imported DLLs, native toolchain markers, and script package/engine references from real Evidence records.
        </p>
      </div>

      {items.length === 0 ? (
        <EmptyLabState
          icon={<BookOpen className="h-5 w-5" />}
          title="No libraries or DLL imports observed yet"
          description="Scan a PE executable (.exe/.dll) for full import table DLLs or a JavaScript app/package.json to surface declared dependencies and runtime constraints."
        />
      ) : (
        <div className="xray-card overflow-hidden rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/8 bg-[#0b0e11] font-mono text-[10px] uppercase tracking-wider text-zinc-400">
              <tr>
                <th className="px-4 py-3">Component</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Project</th>
                <th className="px-4 py-3">Observed Detail</th>
                <th className="px-4 py-3">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/6">
              {items.map((item, i) => (
                <tr key={i} className="hover:bg-white/[0.02]">
                  <td className="px-4 py-3 font-mono font-medium text-[#66f5b0]">{item.name}</td>
                  <td className="px-4 py-3 font-mono text-[10px] uppercase text-zinc-400">{item.kind}</td>
                  <td className="px-4 py-3 text-zinc-300">{item.projectName}</td>
                  <td className="px-4 py-3 text-zinc-400">{item.detail}</td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => onOpenEvidence(item.evidenceId)}
                      className="rounded border border-white/10 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-200 hover:border-[#00e87b]/40"
                    >
                      {item.evidenceId.slice(0, 10)}…
                    </button>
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
