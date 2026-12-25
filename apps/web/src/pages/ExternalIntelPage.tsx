import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Database,
  ExternalLink,
  Globe,
  History,
  KeyRound,
  Loader2,
  Lock,
  Package,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api } from "../api";
import type { ProjectSummary } from "../types";

type Tab = "vulns" | "vt" | "packages" | "android" | "config" | "history";

interface ProviderCfg {
  id: "osv" | "nvd" | "virustotal" | "packages" | "android-docs";
  label: string;
  description: string;
  enabled: boolean;
  requiresKey: boolean;
  hasKey: boolean;
  keySource: string;
  keyPreview: string | null;
  rateLimitLabel: string;
  dataSentPolicy: string;
  sourceHomeUrl: string;
}

interface ExtConfig {
  cacheTtlHours: number;
  fileUploadAllowed: false;
  encryption: { algorithm: string; keySource: string };
  providers: ProviderCfg[];
  cacheStats: { entries: number; historyCount: number };
}

interface Envelope {
  provider: string;
  sourceAttribution: string;
  sourceUrl: string;
  provenance: string;
  localConfirmation: false;
  distinctionNotice: string;
  status: string;
  cached: boolean;
  stale: boolean;
  lastCheckedAt: string;
  error: string | null;
  data: unknown;
}

export function ExternalIntelPage({
  projects,
  onToast,
}: {
  projects: ProjectSummary[];
  onToast: (kind: "ok" | "err", text: string) => void;
}) {
  const [tab, setTab] = useState<Tab>("vulns");
  const [cfg, setCfg] = useState<ExtConfig | null>(null);
  const [history, setHistory] = useState<Array<Record<string, unknown>>>([]);

  // OSV state
  const [osvEco, setOsvEco] = useState("npm");
  const [osvName, setOsvName] = useState("");
  const [osvVer, setOsvVer] = useState("");
  const [osvBusy, setOsvBusy] = useState(false);
  const [osvRes, setOsvRes] = useState<Envelope | null>(null);

  // NVD state
  const [nvdQuery, setNvdQuery] = useState("");
  const [nvdBusy, setNvdBusy] = useState(false);
  const [nvdRes, setNvdRes] = useState<Envelope | null>(null);

  // VirusTotal state
  const [vtHash, setVtHash] = useState(projects[0]?.primarySha256 ?? "");
  const [vtApproved, setVtApproved] = useState(false);
  const [vtBusy, setVtBusy] = useState(false);
  const [vtRes, setVtRes] = useState<Envelope | null>(null);

  // Package Metadata state
  const [pkgReg, setPkgReg] = useState<"npm" | "maven" | "pypi">("npm");
  const [pkgName, setPkgName] = useState("");
  const [pkgBusy, setPkgBusy] = useState(false);
  const [pkgRes, setPkgRes] = useState<Envelope | null>(null);

  // Android Docs state
  const [docQuery, setDocQuery] = useState("");
  const [docs, setDocs] = useState<Array<{ key: string; category: string; title: string; summary: string; securityNote: string; officialUrl: string; source: string }>>([]);

  // Config key inputs (write-only)
  const [nvdKeyInput, setNvdKeyInput] = useState("");
  const [vtKeyInput, setVtKeyInput] = useState("");
  const [ttlInput, setTtlInput] = useState(6);

  const loadConfig = async () => {
    try {
      const c = (await api.extIntelConfig()) as unknown as ExtConfig;
      setCfg(c);
      setTtlInput(c.cacheTtlHours);
    } catch {}
  };

  const loadHistory = async () => {
    try {
      const h = await api.extIntelHistory();
      setHistory(h.history);
    } catch {}
  };

  const loadDocs = async (q = "") => {
    try {
      const r = await api.extIntelAndroidDocs(q);
      setDocs(r.items);
    } catch {}
  };

  useEffect(() => {
    void loadConfig();
    void loadHistory();
    void loadDocs("");
  }, []);

  const runOsv = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!osvName.trim()) return;
    setOsvBusy(true);
    try {
      setOsvRes((await api.extIntelLookupOsv({ ecosystem: osvEco, name: osvName.trim(), version: osvVer.trim() || undefined })) as unknown as Envelope);
      void loadConfig();
      void loadHistory();
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "OSV lookup failed.");
    } finally {
      setOsvBusy(false);
    }
  };

  const runNvd = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = nvdQuery.trim();
    if (!q) return;
    setNvdBusy(true);
    try {
      const isCve = /^CVE-\d{4}-\d{4,}$/i.test(q);
      setNvdRes((await api.extIntelLookupNvd(isCve ? { cveId: q } : { query: q })) as unknown as Envelope);
      void loadConfig();
      void loadHistory();
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "NVD lookup failed.");
    } finally {
      setNvdBusy(false);
    }
  };

  const runVt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vtApproved) {
      onToast("err", "Confirm explicit approval before querying VirusTotal by SHA-256 hash.");
      return;
    }
    setVtBusy(true);
    try {
      setVtRes((await api.extIntelLookupVt({ sha256: vtHash.trim(), approved: true })) as unknown as Envelope);
      void loadConfig();
      void loadHistory();
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "VirusTotal lookup failed.");
    } finally {
      setVtBusy(false);
    }
  };

  const runPkg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkgName.trim()) return;
    setPkgBusy(true);
    try {
      setPkgRes((await api.extIntelLookupPkg({ registry: pkgReg, name: pkgName.trim() })) as unknown as Envelope);
      void loadConfig();
      void loadHistory();
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Package lookup failed.");
    } finally {
      setPkgBusy(false);
    }
  };

  const toggleProvider = async (id: ProviderCfg["id"], enabled: boolean) => {
    try {
      const c = (await api.extIntelSaveConfig({ enabled: { [id]: enabled } })) as unknown as ExtConfig;
      setCfg(c);
      onToast("ok", `${id} ${enabled ? "enabled" : "disabled"}.`);
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to update toggle.");
    }
  };

  const saveKey = async (provider: "nvd" | "virustotal", keyVal: string) => {
    if (!keyVal.trim()) return;
    try {
      const c = (await api.extIntelSaveConfig({ providerKey: { provider, apiKey: keyVal.trim() } })) as unknown as ExtConfig;
      setCfg(c);
      if (provider === "nvd") setNvdKeyInput("");
      else setVtKeyInput("");
      onToast("ok", `Encrypted API key saved for ${provider}.`);
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to save key.");
    }
  };

  const deleteKey = async (provider: "nvd" | "virustotal") => {
    try {
      const c = (await api.extIntelDeleteKey(provider)) as unknown as ExtConfig;
      setCfg(c);
      onToast("ok", `Removed stored key for ${provider}.`);
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to delete key.");
    }
  };

  const clearCache = async () => {
    try {
      const r = await api.extIntelClearCache();
      onToast("ok", `Cleared ${r.removed} cached intelligence entries.`);
      void loadConfig();
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to clear cache.");
    }
  };

  const renderEnvelopeMeta = (env: Envelope) => (
    <div className="space-y-2 rounded-lg border border-sky-400/20 bg-sky-950/20 p-3 text-[11px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded bg-sky-500/20 px-2 py-0.5 font-mono text-[9.5px] uppercase text-sky-300">
            External Intel · Not Locally Confirmed
          </span>
          <span className="font-semibold text-zinc-100">{env.sourceAttribution}</span>
          {env.cached && (
            <span className="rounded bg-[#00e87b]/15 px-1.5 py-0.5 font-mono text-[9.5px] text-[#66f5b0]">
              {env.stale ? "STALE CACHE FALLBACK" : "CACHED"}
            </span>
          )}
        </div>
        <span className="font-mono text-[10px] text-zinc-400">
          Checked: {new Date(env.lastCheckedAt).toLocaleString()}
        </span>
      </div>
      {env.error && (
        <div className="flex items-center gap-1.5 text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          {env.error}
        </div>
      )}
    </div>
  );

  return (
    <div className="mx-auto max-w-7xl space-y-6 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-sky-400">
            <Globe className="h-3.5 w-3.5" />
            Optional Third-Party Security Research Layer
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">External Intelligence</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Optional NVD, OSV, VirusTotal (hash-only), package registry metadata, and offline Android Developer Documentation.
          </p>
        </div>
        {cfg && (
          <div className="flex items-center gap-2 rounded-lg border border-white/10 bg-[#080b0e] px-3 py-2 font-mono text-[10px] text-zinc-400">
            <Database className="h-3.5 w-3.5 text-[#00e87b]" />
            {cfg.cacheStats.entries} cached · {cfg.cacheStats.historyCount} lookups · TTL {cfg.cacheTtlHours}h
          </div>
        )}
      </header>

      {/* Distinction & No-Upload Policy Banner */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-100">
        <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
        <div className="flex-1">
          <strong>External vs. Local Distinction:</strong> Results on this page come from external/public references and are <strong>NOT locally confirmed vulnerabilities</strong>. Private APK/binary files are <strong>never uploaded</strong> to any external service. API keys stay encrypted server-side.
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-white/8 pb-2">
        {([
          ["vulns", "OSV & NVD Vulnerabilities", ShieldAlert],
          ["vt", "VirusTotal (Hash-Only)", ShieldCheck],
          ["packages", "Package Metadata", Package],
          ["android", "Android Docs (Offline)", BookOpen],
          ["config", "API Config & Cache", Settings],
          ["history", "Lookup History", History],
        ] as const).map(([id, label, Icon]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              tab === id
                ? "border-[#00e87b]/35 bg-[#00e87b]/12 text-[#66f5b0]"
                : "border-white/8 bg-[#080b0e] text-zinc-400 hover:text-zinc-100"
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </div>

      {/* Tab: OSV & NVD */}
      {tab === "vulns" && (
        <div className="grid gap-5 lg:grid-cols-2">
          {/* OSV */}
          <div className="xray-card space-y-4 rounded-xl p-5">
            <h2 className="font-display text-sm font-semibold text-zinc-100">OSV Dependency Version Matcher</h2>
            <form onSubmit={runOsv} className="space-y-2.5">
              <div className="grid grid-cols-3 gap-2">
                <select value={osvEco} onChange={(e) => setOsvEco(e.target.value)} className="rounded-lg border border-white/10 bg-[#060809] px-2.5 py-2 text-xs text-zinc-100">
                  <option value="npm">npm</option>
                  <option value="Maven">Maven</option>
                  <option value="PyPI">PyPI</option>
                  <option value="Go">Go</option>
                  <option value="NuGet">NuGet</option>
                  <option value="Android">Android</option>
                </select>
                <input value={osvName} onChange={(e) => setOsvName(e.target.value)} placeholder="Package (e.g. lodash)" className="col-span-2 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100" />
              </div>
              <div className="flex gap-2">
                <input value={osvVer} onChange={(e) => setOsvVer(e.target.value)} placeholder="Version (optional, e.g. 4.17.15)" className="flex-1 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100" />
                <button type="submit" disabled={osvBusy || !osvName.trim()} className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] disabled:opacity-40">
                  {osvBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
                  Lookup
                </button>
              </div>
            </form>
            {osvRes && (
              <div className="space-y-3">
                {renderEnvelopeMeta(osvRes)}
                {Array.isArray(osvRes.data) && osvRes.data.length === 0 && (
                  <div className="text-xs text-zinc-400">No OSV advisories returned for this package/version.</div>
                )}
                {Array.isArray(osvRes.data) && (osvRes.data as Array<{ id: string; summary: string; severity: string | null; referenceUrl: string }>).map((v) => (
                  <div key={v.id} className="rounded-lg border border-white/8 bg-[#060809] p-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-[#7ef7be]">{v.id}</span>
                      <a href={v.referenceUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-[10px] text-sky-400 hover:underline">
                        OSV <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                    <p className="mt-1 text-zinc-300">{v.summary}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* NVD */}
          <div className="xray-card space-y-4 rounded-xl p-5">
            <h2 className="font-display text-sm font-semibold text-zinc-100">NIST NVD CVE Lookup</h2>
            <form onSubmit={runNvd} className="flex gap-2">
              <input value={nvdQuery} onChange={(e) => setNvdQuery(e.target.value)} placeholder="CVE ID (e.g. CVE-2021-44228) or keyword" className="flex-1 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100" />
              <button type="submit" disabled={nvdBusy || !nvdQuery.trim()} className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] disabled:opacity-40">
                {nvdBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
                Search
              </button>
            </form>
            {nvdRes && (
              <div className="space-y-3">
                {renderEnvelopeMeta(nvdRes)}
                {Array.isArray(nvdRes.data) && (nvdRes.data as Array<{ cveId: string; description: string; cvssScore: number | null; cvssSeverity: string | null; referenceUrl: string }>).map((c) => (
                  <div key={c.cveId} className="rounded-lg border border-white/8 bg-[#060809] p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-amber-300">
                        {c.cveId} {c.cvssScore !== null ? `· CVSS ${c.cvssScore} (${c.cvssSeverity ?? ""})` : ""}
                      </span>
                      <a href={c.referenceUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-[10px] text-sky-400 hover:underline">
                        NVD <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                    <p className="mt-1 text-zinc-300">{c.description}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab: VirusTotal Hash-Only */}
      {tab === "vt" && (
        <div className="xray-card max-w-2xl space-y-4 rounded-xl p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <ShieldCheck className="h-4 w-4 text-[#00e87b]" />
            VirusTotal API v3 — Strict SHA-256 Hash Lookup
          </div>
          <p className="text-xs text-zinc-400">
            Only sends a 64-character SHA-256 digest via read-only <code className="text-[#7ef7be]">GET /api/v3/files/&#123;sha256&#125;</code>. Private APK/binary files are <strong>never</strong> uploaded.
          </p>
          <form onSubmit={runVt} className="space-y-3">
            <input value={vtHash} onChange={(e) => setVtHash(e.target.value)} placeholder="64-character SHA-256 hex digest" className="w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 font-mono text-xs text-zinc-100" />
            <label className="flex items-start gap-2 rounded-lg border border-white/8 bg-[#060809] p-3 text-xs text-zinc-300">
              <input type="checkbox" checked={vtApproved} onChange={(e) => setVtApproved(e.target.checked)} className="mt-0.5 accent-[#00e87b]" />
              <span>I explicitly approve sending this SHA-256 hash to VirusTotal (no file contents will be uploaded).</span>
            </label>
            <button type="submit" disabled={vtBusy || !vtApproved || vtHash.trim().length !== 64} className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] disabled:opacity-40">
              {vtBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
              Query Hash Reputation
            </button>
          </form>
          {vtRes && (
            <div className="space-y-3">
              {renderEnvelopeMeta(vtRes)}
              {Boolean(vtRes.data) && (
                <pre className="overflow-auto rounded-lg border border-white/8 bg-[#060809] p-3 font-mono text-[11px] text-zinc-300">
                  {JSON.stringify(vtRes.data, null, 2)}
                </pre>
              )}
            </div>
          )}
        </div>
      )}

      {/* Tab: Package Metadata */}
      {tab === "packages" && (
        <div className="xray-card max-w-2xl space-y-4 rounded-xl p-5">
          <h2 className="font-display text-sm font-semibold text-zinc-100">Public Package Metadata Lookup</h2>
          <form onSubmit={runPkg} className="flex flex-wrap gap-2">
            <select value={pkgReg} onChange={(e) => setPkgReg(e.target.value as "npm" | "maven" | "pypi")} className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100">
              <option value="npm">npm</option>
              <option value="maven">Maven Central</option>
              <option value="pypi">PyPI</option>
            </select>
            <input value={pkgName} onChange={(e) => setPkgName(e.target.value)} placeholder="Package (e.g. react or com.squareup.okhttp3:okhttp)" className="flex-1 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100" />
            <button type="submit" disabled={pkgBusy || !pkgName.trim()} className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] disabled:opacity-40">
              {pkgBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
              Lookup
            </button>
          </form>
          {pkgRes && (
            <div className="space-y-3">
              {renderEnvelopeMeta(pkgRes)}
              {Boolean(pkgRes.data) && (
                <pre className="overflow-auto rounded-lg border border-white/8 bg-[#060809] p-3 font-mono text-[11px] text-zinc-300">
                  {JSON.stringify(pkgRes.data, null, 2)}
                </pre>
              )}
            </div>
          )}
        </div>
      )}

      {/* Tab: Offline Android Developer Docs */}
      {tab === "android" && (
        <div className="space-y-4">
          <div className="flex gap-2">
            <input
              value={docQuery}
              onChange={(e) => {
                setDocQuery(e.target.value);
                void loadDocs(e.target.value);
              }}
              placeholder="Search Android permissions, debuggable, exported, allowBackup, targetSdk..."
              className="flex-1 rounded-lg border border-white/10 bg-[#080b0e] px-3 py-2 text-xs text-zinc-100"
            />
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {docs.map((d) => (
              <div key={d.key} className="xray-card space-y-1.5 rounded-xl p-4 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-zinc-100">{d.title}</span>
                  <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[9px] uppercase text-zinc-400">
                    {d.category} · offline
                  </span>
                </div>
                <p className="text-zinc-300">{d.summary}</p>
                <p className="text-[11px] text-amber-200/90">{d.securityNote}</p>
                <a href={d.officialUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 pt-1 font-mono text-[10px] text-sky-400 hover:underline">
                  developer.android.com <ExternalLink className="h-3 w-3" />
                </a>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tab: API Config & Cache */}
      {tab === "config" && cfg && (
        <div className="space-y-4">
          <div className="xray-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
            <div className="flex items-center gap-2 text-xs text-zinc-300">
              <Lock className="h-4 w-4 text-[#00e87b]" />
              <span>Encryption: <code>{cfg.encryption.algorithm}</code> ({cfg.encryption.keySource}) · Write-only keys never exposed to frontend</span>
            </div>
            <div className="flex items-center gap-2">
              <input type="number" min={1} max={168} value={ttlInput} onChange={(e) => setTtlInput(Number(e.target.value))} className="w-20 rounded-lg border border-white/10 bg-[#060809] px-2 py-1 text-xs text-zinc-100" />
              <button
                onClick={() => void api.extIntelSaveConfig({ cacheTtlHours: ttlInput }).then((c) => { setCfg(c as unknown as ExtConfig); onToast("ok", "Cache TTL updated."); })}
                className="rounded-lg border border-white/10 bg-zinc-900 px-3 py-1 text-xs text-zinc-200 hover:border-[#00e87b]/35"
              >
                Save TTL (hrs)
              </button>
              <button onClick={() => void clearCache()} className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1 text-xs text-rose-300">
                <Trash2 className="h-3 w-3" />
                Clear Cache ({cfg.cacheStats.entries})
              </button>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            {cfg.providers.map((p) => (
              <div key={p.id} className="xray-card space-y-3 rounded-xl p-4 text-xs">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-semibold text-zinc-100">{p.label}</div>
                    <div className="mt-0.5 text-[11px] text-zinc-400">{p.description}</div>
                  </div>
                  <label className="flex items-center gap-1.5 font-mono text-[10px]">
                    <input type="checkbox" checked={p.enabled} onChange={(e) => void toggleProvider(p.id, e.target.checked)} className="accent-[#00e87b]" />
                    {p.enabled ? "ON" : "OFF"}
                  </label>
                </div>
                <div className="space-y-0.5 rounded bg-[#060809] p-2.5 font-mono text-[10px] text-zinc-400">
                  <div>Rate Limit: <span className="text-zinc-200">{p.rateLimitLabel}</span></div>
                  <div>Data Sent: <span className="text-zinc-300">{p.dataSentPolicy}</span></div>
                </div>
                {(p.id === "nvd" || p.id === "virustotal") && (
                  <div className="flex gap-2">
                    <div className="relative flex-1">
                      <KeyRound className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={p.id === "nvd" ? nvdKeyInput : vtKeyInput}
                        onChange={(e) => (p.id === "nvd" ? setNvdKeyInput(e.target.value) : setVtKeyInput(e.target.value))}
                        placeholder={p.hasKey ? `Configured (${p.keyPreview})` : "Enter API key to encrypt"}
                        className="w-full rounded-lg border border-white/10 bg-[#060809] py-1.5 pl-8 pr-3 font-mono text-xs text-zinc-100"
                      />
                    </div>
                    <button onClick={() => void saveKey(p.id as "nvd" | "virustotal", p.id === "nvd" ? nvdKeyInput : vtKeyInput)} className="rounded-lg bg-[#00e87b] px-3 py-1.5 text-xs font-semibold text-[#04110b]">
                      Save
                    </button>
                    {p.keySource === "encrypted-db" && (
                      <button onClick={() => void deleteKey(p.id as "nvd" | "virustotal")} className="rounded-lg border border-rose-500/30 px-2 text-rose-300">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tab: History */}
      {tab === "history" && (
        <div className="xray-card overflow-hidden rounded-xl">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="border-b border-white/8 bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
              <tr>
                <th className="px-3 py-2.5">Provider</th>
                <th className="px-3 py-2.5">Query</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Matches</th>
                <th className="px-3 py-2.5">Cache</th>
                <th className="px-3 py-2.5">Last Checked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/6 bg-[#060809]">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">No external intelligence lookups yet.</td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={String(h.id)}>
                    <td className="px-3 py-2 text-[#66f5b0]">{String(h.provider)}</td>
                    <td className="max-w-xs truncate px-3 py-2 text-zinc-200">{String(h.query)}</td>
                    <td className="px-3 py-2 text-zinc-300">{String(h.status)}</td>
                    <td className="px-3 py-2 text-zinc-300">{String(h.matchCount)}</td>
                    <td className="px-3 py-2 text-zinc-400">{h.cached ? "HIT" : "LIVE"}</td>
                    <td className="px-3 py-2 text-zinc-500">{new Date(String(h.checkedAt)).toLocaleString()}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
