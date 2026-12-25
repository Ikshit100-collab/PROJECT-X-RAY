import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Binary,
  ChevronLeft,
  ChevronRight,
  GitCompare,
  Layers,
  Link2,
  Loader2,
  Search,
  Terminal,
  Upload,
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
import { api } from "../api";
import { EmptyLabState, formatBytes, shortHash } from "../components/ui";
import type {
  BinaryAnalysisDetail,
  BinaryAnalysisSummary,
  BinaryCompareResult,
  HexWindowResponse,
} from "../types";

type BinTab = "overview" | "hex" | "sections" | "symbols" | "deps" | "relocs" | "strings" | "compare";

export function BinaryExplorerPage() {
  const [list, setList] = useState<BinaryAnalysisSummary[]>([]);
  const [selected, setSelected] = useState<BinaryAnalysisDetail | null>(null);
  const [tab, setTab] = useState<BinTab>("overview");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);

  // Hex viewer state
  const [hexOffset, setHexOffset] = useState(0);
  const [offsetInput, setOffsetInput] = useState("0x0");
  const [hexData, setHexData] = useState<HexWindowResponse | null>(null);
  const [hexLoading, setHexLoading] = useState(false);

  // Compare state
  const [leftId, setLeftId] = useState("");
  const [rightId, setRightId] = useState("");
  const [compareRes, setCompareRes] = useState<BinaryCompareResult | null>(null);

  const loadList = async (selectId?: string) => {
    try {
      const r = await api.listBinaryAnalyses();
      setList(r.analyses);
      const id = selectId ?? (selected ? selected.id : r.analyses[0]?.id);
      if (id) {
        const d = await api.getBinaryAnalysis(id);
        setSelected(d);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadList();
  }, []);

  const loadHex = async (id: string, off: number) => {
    setHexLoading(true);
    try {
      const data = await api.getBinaryHex(id, off, 256);
      setHexData(data);
      setHexOffset(data.offset);
      setOffsetInput(`0x${data.offset.toString(16)}`);
    } finally {
      setHexLoading(false);
    }
  };

  useEffect(() => {
    if (selected && tab === "hex") {
      void loadHex(selected.id, hexOffset);
    }
  }, [selected?.id, tab]);

  const handleUpload = async (file: File) => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.analyzeBinaryUpload(file);
      setSelected(res);
      setHexOffset(0);
      setOffsetInput("0x0");
      setTab("overview");
      await loadList(res.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Binary analysis failed.");
    } finally {
      setBusy(false);
    }
  };

  const jumpToOffset = (off: number) => {
    if (!selected) return;
    setTab("hex");
    void loadHex(selected.id, off);
  };

  const handleOffsetSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    const raw = offsetInput.trim();
    const parsed = raw.startsWith("0x") || raw.startsWith("0X") ? Number.parseInt(raw.slice(2), 16) : Number.parseInt(raw, 10);
    if (Number.isFinite(parsed) && parsed >= 0) {
      void loadHex(selected.id, parsed);
    }
  };

  const handleCompare = async () => {
    if (!leftId || !rightId) return;
    setCompareRes(await api.compareBinaries(leftId, rightId));
  };

  const q = search.trim().toLowerCase();
  const filteredSections = useMemo(() => (selected?.sections ?? []).filter((s) => !q || s.name.toLowerCase().includes(q) || s.type.toLowerCase().includes(q)), [selected, q]);
  const filteredSymbols = useMemo(() => (selected?.symbols ?? []).filter((s) => !q || s.name.toLowerCase().includes(q) || s.type.toLowerCase().includes(q)), [selected, q]);
  const filteredStrings = useMemo(() => (selected?.strings ?? []).filter((s) => !q || s.value.toLowerCase().includes(q)), [selected, q]);

  const entropyData = useMemo(
    () =>
      (selected?.entropy.blocks ?? []).map((b, i) => ({
        name: `0x${b.offset.toString(16)}`,
        idx: i,
        entropy: b.entropy,
      })),
    [selected]
  );

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Bounded Native Inspector
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Binary Intelligence Explorer
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Safe offline ELF, PE, and Mach-O inspection — headers, sections, segments, symbols, dependencies, relocations, entropy, and random-access hex viewer.
          </p>
        </div>
        <div>
          <input
            ref={fileRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void handleUpload(f);
              e.target.value = "";
            }}
          />
          <button
            disabled={busy}
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:opacity-50"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
            {busy ? "Inspecting..." : "Upload Binary / Library"}
          </button>
        </div>
      </header>

      {error && <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">{error}</div>}

      <div className="grid gap-5 lg:grid-cols-[260px_1fr]">
        {/* Binary list */}
        <div className="xray-card flex max-h-[calc(100vh-11rem)] flex-col rounded-xl p-3.5">
          <div className="mb-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            Inspected Binaries ({list.length})
          </div>
          <div className="flex-1 space-y-1.5 overflow-y-auto pr-1">
            {list.map((b) => (
              <button
                key={b.id}
                onClick={async () => {
                  const d = await api.getBinaryAnalysis(b.id);
                  setSelected(d);
                  setHexOffset(0);
                  setOffsetInput("0x0");
                  setTab("overview");
                }}
                className={`w-full rounded-lg border p-2.5 text-left transition ${
                  selected?.id === b.id
                    ? "border-[#00e87b]/35 bg-[#00e87b]/10"
                    : "border-transparent bg-[#060809] hover:border-white/12"
                }`}
              >
                <div className="truncate text-xs font-semibold text-zinc-100">{b.fileName}</div>
                <div className="mt-0.5 flex items-center gap-2 font-mono text-[10px]">
                  <span className="uppercase text-[#66f5b0]">{b.format}</span>
                  <span className="truncate text-zinc-500">{b.architecture}</span>
                </div>
                <div className="mt-1 font-mono text-[10px] text-zinc-500">
                  {b.sectionCount} sec • {b.symbolCount} sym
                </div>
              </button>
            ))}
            {list.length === 0 && <div className="py-8 text-center text-xs text-zinc-500">No binaries yet.</div>}
          </div>
        </div>

        {/* Main Workspace */}
        <div className="min-w-0 space-y-4">
          {!selected ? (
            <EmptyLabState
              icon={<Binary className="h-5 w-5" />}
              title="Upload an ELF, PE, Mach-O, or native library"
              description="Inspect headers, sections, segments, symbols, dynamic imports/exports, relocations, entropy charts, and raw Hex/ASCII slices safely without executing the file."
              ctaLabel="Upload Binary"
              onCta={() => fileRef.current?.click()}
            />
          ) : (
            <>
              {/* Header */}
              <div className="xray-card rounded-xl p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-display text-lg font-bold text-zinc-50">{selected.file.name}</h2>
                      <span className="rounded border border-[#00e87b]/30 bg-[#00e87b]/10 px-2 py-0.5 font-mono text-[10px] uppercase text-[#66f5b0]">
                        {selected.format}
                      </span>
                      <span className="rounded border border-white/10 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-300">
                        {selected.architecture}
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[10px] text-zinc-500">
                      <span>{selected.fileType}</span>
                      <span>{formatBytes(selected.file.sizeBytes)}</span>
                      <span>Entropy: {selected.entropy.overall}</span>
                      <span>SHA-256: {shortHash(selected.file.sha256)}</span>
                    </div>
                  </div>
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                    <input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Filter..."
                      className="w-44 rounded-lg border border-white/10 bg-[#060809] py-1.5 pl-8 pr-2.5 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
                    />
                  </div>
                </div>

                <div className="mt-4 flex flex-wrap gap-1 border-t border-white/8 pt-3">
                  {[
                    { id: "overview" as BinTab, label: "Headers & Entropy", icon: Activity },
                    { id: "hex" as BinTab, label: "Hex / ASCII", icon: Terminal },
                    { id: "sections" as BinTab, label: `Sections (${selected.sections.length})`, icon: Layers },
                    { id: "symbols" as BinTab, label: `Symbols (${selected.symbolsTotal})`, icon: Binary },
                    { id: "deps" as BinTab, label: `Deps & Imports (${selected.dependencies.length})`, icon: Link2 },
                    { id: "relocs" as BinTab, label: `Relocs (${selected.relocationsTotal})`, icon: Layers },
                    { id: "strings" as BinTab, label: `Strings (${selected.strings.length})`, icon: Terminal },
                    { id: "compare" as BinTab, label: "Compare", icon: GitCompare },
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

              {/* Overview & Entropy */}
              {tab === "overview" && (
                <div className="space-y-4">
                  <div className="xray-card grid gap-3 rounded-xl p-5 sm:grid-cols-2 lg:grid-cols-4">
                    {selected.headerFields.map((h) => (
                      <div key={h.label} className="rounded-lg border border-white/6 bg-[#060809] p-3">
                        <div className="font-mono text-[10px] uppercase text-zinc-500">{h.label}</div>
                        <div className="mt-1 truncate font-mono text-xs text-zinc-100">{h.value}</div>
                      </div>
                    ))}
                  </div>
                  <div className="xray-card rounded-xl p-5">
                    <h3 className="font-display text-sm font-semibold text-zinc-100">
                      Binary Entropy Visualization (bounded sampling)
                    </h3>
                    <div className="mt-4 h-56">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={entropyData}>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                          <XAxis dataKey="name" stroke="#71717a" fontSize={10} interval="preserveStartEnd" />
                          <YAxis domain={[0, 8]} stroke="#71717a" fontSize={11} />
                          <Tooltip contentStyle={{ backgroundColor: "#0b0e11", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 8, fontSize: 12 }} />
                          <Bar dataKey="entropy" radius={[3, 3, 0, 0]}>
                            {entropyData.map((d, i) => (
                              <Cell key={i} fill={d.entropy >= 7.2 ? "#ef4444" : d.entropy <= 1.0 ? "#52525b" : "#00e87b"} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </div>
              )}

              {/* Hex / ASCII Viewer */}
              {tab === "hex" && (
                <div className="xray-card space-y-3 rounded-xl p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <form onSubmit={handleOffsetSubmit} className="flex items-center gap-2">
                      <span className="font-mono text-[10px] uppercase text-zinc-400">Offset:</span>
                      <input
                        value={offsetInput}
                        onChange={(e) => setOffsetInput(e.target.value)}
                        className="w-32 rounded-lg border border-white/10 bg-[#060809] px-2.5 py-1 font-mono text-xs text-[#66f5b0] focus:border-[#00e87b] focus:outline-none"
                      />
                      <button type="submit" className="rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/12 px-2.5 py-1 font-mono text-[10px] uppercase text-[#66f5b0]">
                        Jump
                      </button>
                    </form>
                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => void loadHex(selected.id, Math.max(0, hexOffset - 256))}
                        className="rounded-lg border border-white/10 bg-zinc-900 p-1.5 text-zinc-300 hover:border-[#00e87b]/40"
                      >
                        <ChevronLeft className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => void loadHex(selected.id, hexOffset + 256)}
                        className="rounded-lg border border-white/10 bg-zinc-900 p-1.5 text-zinc-300 hover:border-[#00e87b]/40"
                      >
                        <ChevronRight className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {/* Quick section jump chips */}
                  {selected.sections.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {selected.sections.slice(0, 12).map((s, i) => (
                        <button
                          key={i}
                          onClick={() => void loadHex(selected.id, s.fileOffset)}
                          className="rounded border border-white/10 bg-[#060809] px-2 py-0.5 font-mono text-[10px] text-zinc-400 hover:border-[#00e87b]/40 hover:text-[#66f5b0]"
                        >
                          {s.name} @ 0x{s.fileOffset.toString(16)}
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="overflow-auto rounded-lg border border-white/8 bg-[#050708] p-4 font-mono text-[11px] leading-6">
                    {hexLoading ? (
                      <div className="flex items-center gap-2 text-zinc-400">
                        <Loader2 className="h-4 w-4 animate-spin text-[#00e87b]" /> Reading bounded slice...
                      </div>
                    ) : (
                      hexData?.rows.map((r) => (
                        <div key={r.offset} className="flex gap-4 whitespace-pre">
                          <span className="text-[#00e87b]">0x{r.offset.toString(16).padStart(8, "0")}</span>
                          <span className="text-zinc-200">{r.hex.join(" ").padEnd(47, " ")}</span>
                          <span className="border-l border-white/10 pl-3 text-zinc-400">{r.ascii}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {/* Sections & Segments */}
              {tab === "sections" && (
                <div className="space-y-4">
                  <div className="xray-card overflow-hidden rounded-xl">
                    <div className="border-b border-white/8 px-4 py-2.5 font-mono text-[10px] uppercase text-zinc-400">
                      Section Tree ({filteredSections.length}) — click a row to inspect in Hex Viewer
                    </div>
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="bg-[#0b0e11] text-[10px] uppercase text-zinc-500">
                        <tr>
                          <th className="px-4 py-2">Name</th>
                          <th className="px-4 py-2">Type</th>
                          <th className="px-4 py-2">Virt Addr</th>
                          <th className="px-4 py-2">Offset</th>
                          <th className="px-4 py-2">Size</th>
                          <th className="px-4 py-2">Flags</th>
                          <th className="px-4 py-2">Entropy</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {filteredSections.map((s, i) => (
                          <tr
                            key={i}
                            onClick={() => jumpToOffset(s.fileOffset)}
                            className="cursor-pointer hover:bg-[#00e87b]/[0.05]"
                          >
                            <td className="px-4 py-2 text-[#66f5b0]">{s.name}</td>
                            <td className="px-4 py-2 text-zinc-400">{s.type}</td>
                            <td className="px-4 py-2 text-zinc-300">{s.virtualAddress}</td>
                            <td className="px-4 py-2 text-zinc-400">0x{s.fileOffset.toString(16)}</td>
                            <td className="px-4 py-2 text-zinc-400">{formatBytes(s.size)}</td>
                            <td className="px-4 py-2 text-zinc-400">{s.flags.join("") || "—"}</td>
                            <td className="px-4 py-2 text-zinc-300">{s.entropy ?? "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {selected.segments.length > 0 && (
                    <div className="xray-card overflow-hidden rounded-xl">
                      <div className="border-b border-white/8 px-4 py-2.5 font-mono text-[10px] uppercase text-zinc-400">
                        Program Segments ({selected.segments.length})
                      </div>
                      <table className="w-full text-left font-mono text-[11px]">
                        <tbody className="divide-y divide-white/6">
                          {selected.segments.map((sg, i) => (
                            <tr key={i} className="hover:bg-white/[0.02]">
                              <td className="px-4 py-2 text-[#66f5b0]">{sg.name}</td>
                              <td className="px-4 py-2 text-zinc-300">{sg.virtualAddress}</td>
                              <td className="px-4 py-2 text-zinc-400">0x{sg.fileOffset.toString(16)}</td>
                              <td className="px-4 py-2 text-zinc-400">{formatBytes(sg.fileSize)}</td>
                              <td className="px-4 py-2 text-zinc-400">{sg.flags.join("") || "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* Symbols */}
              {tab === "symbols" && (
                <div className="xray-card overflow-hidden rounded-xl">
                  <div className="max-h-[28rem] overflow-auto">
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="sticky top-0 border-b border-white/8 bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
                        <tr>
                          <th className="px-4 py-2">Name</th>
                          <th className="px-4 py-2">Address</th>
                          <th className="px-4 py-2">Type</th>
                          <th className="px-4 py-2">Binding</th>
                          <th className="px-4 py-2">Source</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {filteredSymbols.map((sym, i) => (
                          <tr key={i} className="hover:bg-white/[0.02]">
                            <td className="break-all px-4 py-2 text-[#66f5b0]">{sym.name}</td>
                            <td className="px-4 py-2 text-zinc-300">{sym.address}</td>
                            <td className="px-4 py-2 text-zinc-400">{sym.type}</td>
                            <td className="px-4 py-2 text-zinc-400">{sym.binding}</td>
                            <td className="px-4 py-2 text-zinc-500">{sym.source}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Deps & Imports */}
              {tab === "deps" && (
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="xray-card rounded-xl p-4">
                    <h3 className="font-display text-sm font-semibold text-zinc-100">
                      Dynamic Dependencies ({selected.dependencies.length})
                    </h3>
                    <div className="mt-3 space-y-1.5 font-mono text-[11px]">
                      {selected.dependencies.length ? (
                        selected.dependencies.map((d) => (
                          <div key={d} className="rounded bg-[#060809] px-3 py-1.5 text-[#66f5b0]">{d}</div>
                        ))
                      ) : (
                        <div className="text-xs text-zinc-500">None declared.</div>
                      )}
                    </div>
                  </div>
                  <div className="xray-card rounded-xl p-4">
                    <h3 className="font-display text-sm font-semibold text-zinc-100">
                      Exports ({selected.exports.length})
                    </h3>
                    <div className="mt-3 max-h-64 space-y-1 overflow-auto font-mono text-[11px]">
                      {selected.exports.length ? (
                        selected.exports.map((ex) => (
                          <div key={ex} className="rounded bg-[#060809] px-3 py-1 text-zinc-200">{ex}</div>
                        ))
                      ) : (
                        <div className="text-xs text-zinc-500">No export table symbols.</div>
                      )}
                    </div>
                  </div>
                  {selected.imports.length > 0 && (
                    <div className="xray-card col-span-full rounded-xl p-4">
                      <h3 className="font-display text-sm font-semibold text-zinc-100">
                        PE Import Table ({selected.imports.length} DLLs)
                      </h3>
                      <div className="mt-3 space-y-2">
                        {selected.imports.map((imp) => (
                          <div key={imp.library} className="rounded-lg border border-white/8 bg-[#060809] p-3 font-mono text-[11px]">
                            <div className="text-[#66f5b0]">{imp.library} ({imp.functionCount} APIs)</div>
                            <div className="mt-1 text-zinc-400">{imp.symbols.slice(0, 16).join(", ")}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Relocations */}
              {tab === "relocs" && (
                <div className="xray-card overflow-hidden rounded-xl">
                  <div className="max-h-96 overflow-auto">
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="sticky top-0 bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
                        <tr>
                          <th className="px-4 py-2">Offset</th>
                          <th className="px-4 py-2">Type</th>
                          <th className="px-4 py-2">Symbol</th>
                          <th className="px-4 py-2">Section</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {selected.relocations.map((r, i) => (
                          <tr key={i} className="hover:bg-white/[0.02]">
                            <td className="px-4 py-2 text-[#00e87b]">{r.offset}</td>
                            <td className="px-4 py-2 text-zinc-300">{r.type}</td>
                            <td className="px-4 py-2 text-zinc-400">{r.symbolName ?? "—"}</td>
                            <td className="px-4 py-2 text-zinc-500">{r.section ?? "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Strings */}
              {tab === "strings" && (
                <div className="xray-card overflow-hidden rounded-xl">
                  <div className="max-h-96 overflow-auto">
                    <table className="w-full text-left font-mono text-[11px]">
                      <tbody className="divide-y divide-white/6">
                        {filteredStrings.map((s, i) => (
                          <tr key={i} onClick={() => jumpToOffset(s.offset)} className="cursor-pointer hover:bg-[#00e87b]/[0.04]">
                            <td className="px-4 py-2 text-[#00e87b]">0x{s.offset.toString(16)}</td>
                            <td className="break-all px-4 py-2 text-zinc-200">{s.value}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Binary Compare */}
              {tab === "compare" && (
                <div className="space-y-4">
                  <div className="xray-card flex flex-wrap items-end gap-3 rounded-xl p-4">
                    <select value={leftId} onChange={(e) => setLeftId(e.target.value)} className="flex-1 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100">
                      <option value="">Baseline binary...</option>
                      {list.map((b) => <option key={b.id} value={b.id}>{b.fileName} ({b.format})</option>)}
                    </select>
                    <select value={rightId} onChange={(e) => setRightId(e.target.value)} className="flex-1 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100">
                      <option value="">Candidate binary...</option>
                      {list.map((b) => <option key={b.id} value={b.id}>{b.fileName} ({b.format})</option>)}
                    </select>
                    <button onClick={() => void handleCompare()} className="rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b]">
                      Compare Metadata
                    </button>
                  </div>
                  {compareRes && (
                    <div className="xray-card space-y-3 rounded-xl p-5 font-mono text-xs">
                      <div>SHA-256 Match: <span className={compareRes.sha256Match ? "text-[#00e87b]" : "text-amber-300"}>{String(compareRes.sha256Match)}</span> | Arch Match: {String(compareRes.archMatch)}</div>
                      <div>Size Delta: {compareRes.sizeDiffBytes} bytes | Entropy Delta: {compareRes.entropyDelta}</div>
                      <div>Sections Added: {compareRes.sectionsAdded.join(", ") || "none"} | Removed: {compareRes.sectionsRemoved.join(", ") || "none"}</div>
                      <div>Deps Added: {compareRes.depsAdded.join(", ") || "none"} | Removed: {compareRes.depsRemoved.join(", ") || "none"}</div>
                      <div>Symbols Added: {compareRes.symbolsAdded.length} | Removed: {compareRes.symbolsRemoved.length}</div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
