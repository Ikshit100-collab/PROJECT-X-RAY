import React, { useEffect, useMemo, useState } from "react";
import {
  Code2,
  Cpu,
  Globe,
  KeyRound,
  Layers,
  Loader2,
  Play,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api } from "../api";
import { EmptyLabState, formatBytes, SEVERITY_STYLES } from "../components/ui";
import type {
  ApkAnalysisSummary,
  StaticAnalysisDetail,
  StaticAnalysisSummary,
} from "../types";

type StaticTab = "findings" | "dex" | "classes" | "methods" | "apis" | "urls";

export function StaticAnalysisPage({ onOpenApk }: { onOpenApk: () => void }) {
  const [analyses, setAnalyses] = useState<StaticAnalysisSummary[]>([]);
  const [apks, setApks] = useState<ApkAnalysisSummary[]>([]);
  const [selected, setSelected] = useState<StaticAnalysisDetail | null>(null);
  const [tab, setTab] = useState<StaticTab>("findings");
  const [search, setSearch] = useState("");
  const [confFilter, setConfFilter] = useState<"all" | "confirmed" | "heuristic">("all");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [busyApkId, setBusyApkId] = useState<string | null>(null);

  const loadAll = async (selectId?: string) => {
    try {
      const [st, ap] = await Promise.all([api.listStaticAnalyses(), api.listApkAnalyses()]);
      setAnalyses(st.analyses);
      setApks(ap.analyses);
      const id = selectId ?? (selected ? selected.id : st.analyses[0]?.id);
      if (id) {
        setSelected(await api.getStaticAnalysis(id));
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleRunOnApk = async (apkId: string) => {
    setBusyApkId(apkId);
    try {
      const res = await api.runStaticOnApk(apkId);
      setSelected(res);
      setTab("findings");
      await loadAll(res.id);
    } finally {
      setBusyApkId(null);
    }
  };

  const q = search.trim().toLowerCase();

  const filteredFindings = useMemo(() => {
    if (!selected) return [];
    return selected.findings.filter((f) => {
      if (confFilter !== "all" && f.confidence !== confFilter) return false;
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (q) {
        const hay = `${f.name} ${f.ruleId} ${f.technicalEvidence} ${f.location} ${f.explanation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [selected, confFilter, sevFilter, q]);

  const filteredClasses = useMemo(() => {
    if (!selected) return [];
    return selected.classes.filter(
      (c) => !q || c.name.toLowerCase().includes(q) || c.packageName.toLowerCase().includes(q) || (c.superClass ?? "").toLowerCase().includes(q)
    );
  }, [selected, q]);

  const filteredMethods = useMemo(() => {
    if (!selected) return [];
    return selected.methodsSample.filter((m) => !q || m.signature.toLowerCase().includes(q));
  }, [selected, q]);

  const filteredFields = useMemo(() => {
    if (!selected) return [];
    return selected.fieldsSample.filter((f) => !q || `${f.className}.${f.name}:${f.type}`.toLowerCase().includes(q));
  }, [selected, q]);

  const filteredUrls = useMemo(() => {
    if (!selected) return [];
    return selected.urls.filter((u) => !q || u.url.toLowerCase().includes(q) || u.domain.toLowerCase().includes(q));
  }, [selected, q]);

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Bytecode & Pattern Intelligence
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Advanced Static Analysis Lab
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Real DEX header/symbol/hierarchy parsing, API/crypto/reflection/WebView detection, entropy-gated credential patterns, and permission combos.
          </p>
        </div>
        <button
          onClick={onOpenApk}
          className="rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096]"
        >
          Upload APK to Analyze
        </button>
      </header>

      <div className="grid gap-5 lg:grid-cols-[270px_1fr]">
        {/* Left analyses list + quick run on existing APKs */}
        <div className="xray-card flex max-h-[calc(100vh-11rem)] flex-col rounded-xl p-3.5 space-y-3">
          <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            Static Reports ({analyses.length})
          </div>
          <div className="flex-1 space-y-1.5 overflow-y-auto pr-1">
            {analyses.map((a) => (
              <button
                key={a.id}
                onClick={async () => setSelected(await api.getStaticAnalysis(a.id))}
                className={`w-full rounded-lg border p-2.5 text-left transition ${
                  selected?.id === a.id
                    ? "border-[#00e87b]/35 bg-[#00e87b]/10"
                    : "border-transparent bg-[#060809] hover:border-white/12"
                }`}
              >
                <div className="truncate text-xs font-semibold text-zinc-100">{a.targetName}</div>
                <div className="mt-1 flex flex-wrap gap-1.5 font-mono text-[10px]">
                  <span className="text-[#66f5b0]">{a.dexCount} DEX</span>
                  <span className="text-zinc-500">{a.classCount} cls</span>
                  <span className="text-rose-300">{a.confirmedCount} conf</span>
                  <span className="text-amber-300">{a.heuristicCount} heur</span>
                </div>
              </button>
            ))}
            {analyses.length === 0 && (
              <div className="py-6 text-center text-xs text-zinc-500">No static analyses yet.</div>
            )}
          </div>

          {apks.length > 0 && (
            <div className="border-t border-white/8 pt-3 space-y-1.5">
              <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                Re-run on APK
              </div>
              {apks.slice(0, 4).map((apk) => (
                <button
                  key={apk.id}
                  disabled={busyApkId === apk.id}
                  onClick={() => void handleRunOnApk(apk.id)}
                  className="flex w-full items-center justify-between rounded-lg border border-white/8 bg-[#060809] px-2.5 py-1.5 text-[11px] text-zinc-300 hover:border-[#00e87b]/40"
                >
                  <span className="truncate">{apk.appLabel || apk.fileName}</span>
                  {busyApkId === apk.id ? (
                    <Loader2 className="h-3 w-3 shrink-0 animate-spin text-[#00e87b]" />
                  ) : (
                    <Play className="h-3 w-3 shrink-0 text-[#00e87b]" />
                  )}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Main Workspace */}
        <div className="min-w-0 space-y-4">
          {!selected ? (
            <EmptyLabState
              icon={<Cpu className="h-5 w-5" />}
              title="No static analysis report selected"
              description="Upload an APK in APK Intelligence — the Advanced Static Analysis Engine automatically parses every classes*.dex file, builds class hierarchies, classifies APIs/crypto/WebView/reflection, and separates confirmed config findings from heuristic indicators."
              ctaLabel="Open APK Intelligence"
              onCta={onOpenApk}
            />
          ) : (
            <>
              {/* Header & Counters */}
              <div className="xray-card rounded-xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="font-display text-lg font-bold text-zinc-50">{selected.targetName}</h2>
                    <div className="mt-1 flex flex-wrap gap-3 font-mono text-[11px] text-zinc-400">
                      <span>{selected.dexFiles.length} DEX</span>
                      <span>{selected.classesTotal} classes</span>
                      <span>{selected.methodsTotal} methods</span>
                      <span>{selected.fieldsTotal} fields</span>
                      <span>{selected.uniqueDomains.length} domains</span>
                      <span>{selected.durationMs} ms</span>
                    </div>
                  </div>
                  <div className="flex gap-2 font-mono text-[10px] uppercase">
                    <span className="rounded-lg border border-rose-500/30 bg-rose-500/12 px-2.5 py-1 text-rose-300">
                      {selected.counts.confirmedFindings} Confirmed
                    </span>
                    <span className="rounded-lg border border-amber-500/30 bg-amber-500/12 px-2.5 py-1 text-amber-300">
                      {selected.counts.heuristicFindings} Heuristic
                    </span>
                  </div>
                </div>

                {/* Search + Tabs */}
                <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/8 pt-3">
                  <div className="flex flex-wrap gap-1">
                    {[
                      { id: "findings" as StaticTab, label: `Findings (${selected.counts.totalFindings})`, icon: ShieldAlert },
                      { id: "dex" as StaticTab, label: `DEX (${selected.dexFiles.length})`, icon: Cpu },
                      { id: "classes" as StaticTab, label: `Classes (${selected.classesTotal})`, icon: Layers },
                      { id: "methods" as StaticTab, label: `Methods & Fields`, icon: Code2 },
                      { id: "apis" as StaticTab, label: `APIs / Crypto / WebView`, icon: KeyRound },
                      { id: "urls" as StaticTab, label: `URLs & Creds`, icon: Globe },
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
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                    <input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Search current view..."
                      className="w-52 rounded-lg border border-white/10 bg-[#060809] py-1.5 pl-8 pr-2.5 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
                    />
                  </div>
                </div>
              </div>

              {/* TAB: FINDINGS */}
              {tab === "findings" && (
                <div className="space-y-3">
                  <div className="flex flex-wrap gap-2">
                    {(["all", "confirmed", "heuristic"] as const).map((c) => (
                      <button
                        key={c}
                        onClick={() => setConfFilter(c)}
                        className={`rounded-lg border px-2.5 py-1 font-mono text-[10px] uppercase ${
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
                      <option value="info">Info</option>
                    </select>
                  </div>

                  {filteredFindings.length === 0 ? (
                    <div className="xray-card rounded-xl p-10 text-center text-xs text-zinc-400">
                      No findings match your current filters.
                    </div>
                  ) : (
                    filteredFindings.map((f) => (
                      <div key={f.id} className="xray-card space-y-2 rounded-xl p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.info}`}>
                              {f.severity}
                            </span>
                            <span
                              className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${
                                f.confidence === "confirmed"
                                  ? "border-rose-500/35 bg-rose-500/10 text-rose-200"
                                  : "border-amber-500/30 bg-amber-500/10 text-amber-200"
                              }`}
                            >
                              {f.confidence}
                            </span>
                            <span className="font-mono text-[10px] uppercase text-zinc-500">{f.category}</span>
                          </div>
                          <span className="font-mono text-[11px] text-zinc-500">{f.location}</span>
                        </div>
                        <h3 className="text-sm font-semibold text-zinc-100">{f.name}</h3>
                        <div className="rounded-lg border border-white/8 bg-[#050708] px-3 py-2 font-mono text-[11px] text-[#b9f7da] break-all">
                          {f.technicalEvidence}
                        </div>
                        <div className="grid gap-2 pt-1 text-xs md:grid-cols-3">
                          <div>
                            <div className="font-mono text-[10px] uppercase text-zinc-500">Explanation</div>
                            <p className="mt-0.5 text-zinc-300">{f.explanation}</p>
                          </div>
                          <div>
                            <div className="font-mono text-[10px] uppercase text-zinc-500">Potential Impact</div>
                            <p className="mt-0.5 text-zinc-300">{f.potentialImpact}</p>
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
              )}

              {/* TAB: DEX */}
              {tab === "dex" && (
                <div className="grid gap-3 md:grid-cols-2">
                  {selected.dexFiles.map((d) => (
                    <div key={d.path} className="xray-card rounded-xl p-4 font-mono text-[11px] space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-sm font-semibold text-[#66f5b0]">{d.path}</span>
                        <span className="rounded border border-white/10 bg-zinc-900 px-2 py-0.5 text-[10px]">
                          DEX v{d.version}
                        </span>
                      </div>
                      <div className="text-zinc-400">Size: {formatBytes(d.sizeBytes)}</div>
                      <div className="text-zinc-400">Checksum (Adler-32): 0x{d.checksumHex}</div>
                      <div className="truncate text-zinc-500">SHA-1: {d.signatureSha1Hex}</div>
                      <div className="grid grid-cols-3 gap-2 pt-2 text-[10px]">
                        <div className="rounded bg-[#060809] p-2">Strings: {d.stringCount}</div>
                        <div className="rounded bg-[#060809] p-2">Types: {d.typeCount}</div>
                        <div className="rounded bg-[#060809] p-2">Protos: {d.protoCount}</div>
                        <div className="rounded bg-[#060809] p-2">Fields: {d.fieldCount}</div>
                        <div className="rounded bg-[#060809] p-2">Methods: {d.methodCount}</div>
                        <div className="rounded bg-[#060809] p-2">Classes: {d.classDefCount}</div>
                      </div>
                    </div>
                  ))}
                  {selected.dexFiles.length === 0 && (
                    <div className="xray-card col-span-2 rounded-xl p-10 text-center text-xs text-zinc-400">
                      No classes*.dex files were found in this archive.
                    </div>
                  )}
                </div>
              )}

              {/* TAB: CLASSES & HIERARCHY */}
              {tab === "classes" && (
                <div className="xray-card overflow-hidden rounded-xl">
                  <div className="max-h-[30rem] overflow-auto">
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="sticky top-0 border-b border-white/8 bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
                        <tr>
                          <th className="px-4 py-2.5">Class</th>
                          <th className="px-4 py-2.5">Extends</th>
                          <th className="px-4 py-2.5">Flags / Hints</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {filteredClasses.map((c, i) => (
                          <tr key={i} className="hover:bg-white/[0.02]">
                            <td className="break-all px-4 py-2 text-[#66f5b0]">{c.name}</td>
                            <td className="break-all px-4 py-2 text-zinc-400">{c.superClass ?? "—"}</td>
                            <td className="px-4 py-2 text-zinc-500">
                              {[...c.accessFlags, ...(c.isKotlinHint ? ["kotlin-hint"] : []), ...(c.isObfuscatedNameHint ? ["obf-name"] : [])].join(", ") || "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* TAB: METHODS & FIELDS */}
              {tab === "methods" && (
                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="xray-card overflow-hidden rounded-xl">
                    <div className="border-b border-white/8 px-4 py-2.5 font-mono text-[10px] uppercase text-zinc-400">
                      Methods ({filteredMethods.length} / {selected.methodsTotal})
                    </div>
                    <div className="max-h-96 overflow-auto p-3 font-mono text-[11px] space-y-1">
                      {filteredMethods.map((m, i) => (
                        <div key={i} className="truncate rounded bg-[#060809] px-2.5 py-1.5 text-zinc-200">
                          {m.signature}
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="xray-card overflow-hidden rounded-xl">
                    <div className="border-b border-white/8 px-4 py-2.5 font-mono text-[10px] uppercase text-zinc-400">
                      Fields ({filteredFields.length} / {selected.fieldsTotal})
                    </div>
                    <div className="max-h-96 overflow-auto p-3 font-mono text-[11px] space-y-1">
                      {filteredFields.map((f, i) => (
                        <div key={i} className="truncate rounded bg-[#060809] px-2.5 py-1.5 text-zinc-300">
                          {f.type} {f.className}.<span className="text-[#66f5b0]">{f.name}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {/* TAB: APIS / CRYPTO / REFLECTION / WEBVIEW */}
              {tab === "apis" && (
                <div className="grid gap-4 md:grid-cols-2">
                  {[
                    { title: "Cryptography APIs", items: selected.cryptoUsage },
                    { title: "Reflection Indicators", items: selected.reflectionIndicators },
                    { title: "WebView Indicators", items: selected.webviewIndicators },
                    { title: "All Sensitive/Matched APIs", items: selected.apiUsage },
                  ].map((group) => (
                    <div key={group.title} className="xray-card rounded-xl p-4">
                      <h3 className="font-display text-sm font-semibold text-zinc-100">
                        {group.title} ({group.items.length})
                      </h3>
                      <div className="mt-3 max-h-60 space-y-1.5 overflow-auto font-mono text-[11px]">
                        {group.items.length ? (
                          group.items.map((a, i) => (
                            <div key={i} className="rounded bg-[#060809] px-2.5 py-1.5">
                              <div className="break-all text-[#66f5b0]">{a.signature}</div>
                              <div className="text-[10px] text-zinc-500">{a.note} • {a.dexPath}</div>
                            </div>
                          ))
                        ) : (
                          <div className="text-xs text-zinc-500">None referenced in DEX method tables.</div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* TAB: URLS & CREDENTIALS */}
              {tab === "urls" && (
                <div className="space-y-4">
                  <div className="xray-card rounded-xl p-4">
                    <h3 className="font-display text-sm font-semibold text-zinc-100">
                      Credential Pattern Hits — Heuristic Only ({selected.credentialHits.length})
                    </h3>
                    <div className="mt-3 space-y-2">
                      {selected.credentialHits.length ? (
                        selected.credentialHits.map((c, i) => (
                          <div key={i} className="rounded-lg border border-amber-500/25 bg-amber-500/[0.05] p-3 font-mono text-[11px]">
                            <div className="text-amber-200">{c.patternName} • Masked: {c.maskedValue} • Entropy: {c.entropy}</div>
                            <div className="mt-0.5 text-[10px] text-zinc-400">{c.location} — {c.note}</div>
                          </div>
                        ))
                      ) : (
                        <div className="text-xs text-zinc-500">No high-confidence credential patterns detected.</div>
                      )}
                    </div>
                  </div>

                  <div className="xray-card overflow-hidden rounded-xl">
                    <div className="border-b border-white/8 px-4 py-2.5 font-mono text-[10px] uppercase text-zinc-400">
                      Extracted URLs ({filteredUrls.length}) · Unique Domains: {selected.uniqueDomains.length}
                    </div>
                    <div className="max-h-80 overflow-auto">
                      <table className="w-full text-left font-mono text-[11px]">
                        <tbody className="divide-y divide-white/6">
                          {filteredUrls.map((u, i) => (
                            <tr key={i} className="hover:bg-white/[0.02]">
                              <td className="px-4 py-2">
                                <span className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${
                                  u.isCleartext ? "border-amber-500/30 bg-amber-500/12 text-amber-300" : "border-[#00e87b]/25 bg-[#00e87b]/10 text-[#66f5b0]"
                                }`}>
                                  {u.scheme}
                                </span>
                              </td>
                              <td className="break-all px-4 py-2 text-zinc-200">{u.url}</td>
                              <td className="px-4 py-2 text-zinc-500">{u.location}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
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
