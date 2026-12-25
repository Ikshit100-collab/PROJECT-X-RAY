import React, { useEffect, useMemo, useState } from "react";
import {
  Download,
  Layers,
  List,
  Network,
  Search,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api";

interface IntelItem {
  id: string;
  category: string;
  value: string;
  masked: boolean;
  sourceType: string;
  sourceId: string;
  sourceName: string;
  projectId: string | null;
  fileLocation: string;
  offset: number | null;
  encoding: string;
  groupKey: string;
  relatedTerms: string[];
}

interface IntelResponse {
  items: IntelItem[];
  totalMatched: number;
  categoryCounts: Record<string, number>;
  groups: Array<{ groupKey: string; category: string; count: number; sources: string[]; sample: string }>;
  graph: {
    nodes: Array<{ id: string; label: string; kind: "source" | "domain" | "url" | "package" | "library" | "component"; count: number }>;
    edges: Array<{ from: string; to: string; label: string }>;
  };
  regexError: string | null;
  safetyNote: string;
}

const CATEGORIES = [
  { id: "all", label: "All" },
  { id: "url", label: "URLs" },
  { id: "domain", label: "Domains" },
  { id: "ip", label: "IPs" },
  { id: "email", label: "Emails" },
  { id: "file-path", label: "File Paths" },
  { id: "api-endpoint", label: "API Endpoints" },
  { id: "package-name", label: "Packages" },
  { id: "config-key", label: "Config Keys" },
  { id: "certificate-meta", label: "Certificates" },
  { id: "database-ref", label: "Databases" },
  { id: "embedded-json", label: "JSON" },
  { id: "xml-resource", label: "XML" },
  { id: "android-res-id", label: "Android IDs" },
  { id: "sensitive-value", label: "Sensitive" },
  { id: "text-constant", label: "Text Constants" },
];

const CAT_BADGE = (cat: string) => {
  if (cat === "sensitive-value") return "border-rose-500/35 bg-rose-500/12 text-rose-300";
  if (cat === "url" || cat === "domain" || cat === "ip" || cat === "api-endpoint") {
    return "border-amber-500/30 bg-amber-500/12 text-amber-300";
  }
  if (cat === "package-name" || cat === "certificate-meta" || cat === "android-res-id") {
    return "border-[#00e87b]/30 bg-[#00e87b]/10 text-[#66f5b0]";
  }
  if (cat === "database-ref" || cat === "embedded-json" || cat === "xml-resource") {
    return "border-sky-500/30 bg-sky-500/12 text-sky-300";
  }
  return "border-white/10 bg-zinc-900 text-zinc-400";
};

function HighlightText({ text, query, isRegex }: { text: string; query: string; isRegex: boolean }) {
  const q = query.trim();
  if (!q) return <>{text}</>;
  try {
    const escaped = isRegex ? q : q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(${escaped})`, "ig");
    const parts = text.split(re);
    return (
      <>
        {parts.map((part, i) =>
          i % 2 === 1 ? (
            <mark key={i} className="rounded bg-[#00e87b]/30 px-0.5 text-[#d7ffeb]">
              {part}
            </mark>
          ) : (
            <React.Fragment key={i}>{part}</React.Fragment>
          )
        )}
      </>
    );
  } catch {
    return <>{text}</>;
  }
}

export function StringIntelPage({ onOpenEvidence }: { onOpenEvidence: (id: string) => void }) {
  const [view, setView] = useState<"table" | "groups" | "graph">("table");
  const [query, setQuery] = useState("");
  const [isRegex, setIsRegex] = useState(false);
  const [category, setCategory] = useState("all");
  const [sourceType, setSourceType] = useState("all");
  const [data, setData] = useState<IntelResponse | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [activeNodeId, setActiveNodeId] = useState<string | null>(null);

  useEffect(() => {
    const t = setTimeout(() => {
      void api.stringsIntel(query, category, isRegex, sourceType).then(setData).catch(() => {});
    }, 150);
    return () => clearTimeout(t);
  }, [query, category, isRegex, sourceType]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const exportRows = (format: "json" | "csv") => {
    if (!data) return;
    const rows =
      selectedIds.size > 0
        ? data.items.filter((i) => selectedIds.has(i.id))
        : data.items;
    if (rows.length === 0) return;

    let blob: Blob;
    let filename: string;
    if (format === "json") {
      blob = new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" });
      filename = "xray-string-intelligence.json";
    } else {
      const header = "category,sourceType,sourceName,fileLocation,offset,encoding,masked,value";
      const lines = rows.map((r) =>
        [
          r.category,
          r.sourceType,
          r.sourceName,
          r.fileLocation,
          r.offset ?? "",
          r.encoding,
          r.masked,
          `"${r.value.replace(/"/g, '""')}"`,
        ].join(",")
      );
      blob = new Blob([[header, ...lines].join("\n")], { type: "text/csv;charset=utf-8" });
      filename = "xray-string-intelligence.csv";
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Compute deterministic radial/layered layout for SVG relationship graph
  const layoutGraph = useMemo(() => {
    if (!data?.graph) return { nodes: [], edges: [] };
    const sources = data.graph.nodes.filter((n) => n.kind === "source");
    const targets = data.graph.nodes.filter((n) => n.kind !== "source");

    const pos = new Map<string, { x: number; y: number }>();
    const w = 900;
    const h = Math.max(420, Math.max(sources.length, targets.length) * 34 + 80);

    sources.forEach((n, i) => {
      const y = ((i + 1) / (sources.length + 1)) * h;
      pos.set(n.id, { x: 170, y });
    });

    targets.forEach((n, i) => {
      const y = ((i + 1) / (targets.length + 1)) * h;
      const x = n.kind === "library" ? 560 : n.kind === "component" ? 640 : 720;
      pos.set(n.id, { x, y });
    });

    return {
      width: w,
      height: h,
      nodes: data.graph.nodes.map((n) => ({ ...n, ...(pos.get(n.id) ?? { x: 450, y: 200 }) })),
      edges: data.graph.edges
        .map((e) => {
          const from = pos.get(e.from);
          const to = pos.get(e.to);
          return from && to ? { ...e, fromPos: from, toPos: to } : null;
        })
        .filter((x): x is NonNullable<typeof x> => x !== null),
    };
  }, [data?.graph]);

  const nodeColor = (kind: string) => {
    if (kind === "source") return "#00e87b";
    if (kind === "domain" || kind === "url") return "#f59e0b";
    if (kind === "library") return "#38bdf8";
    if (kind === "component") return "#f43f5e";
    return "#a1a1aa";
  };

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            15-Category Indicator Engine
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            String & Resource Intelligence
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Unified search, regex filtering, grouping, export, and relationship graph across all APKs, binaries, and static Evidence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => exportRows("json")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-[#00e87b]/40"
          >
            <Download className="h-3.5 w-3.5 text-[#00e87b]" />
            Export JSON {selectedIds.size > 0 ? `(${selectedIds.size})` : ""}
          </button>
          <button
            onClick={() => exportRows("csv")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-[#00e87b]/40"
          >
            <Download className="h-3.5 w-3.5" />
            CSV
          </button>
        </div>
      </header>

      {/* Safety reminder */}
      <div className="flex items-center gap-2 rounded-lg border border-[#00e87b]/20 bg-[#00e87b]/[0.04] px-3.5 py-2 font-mono text-[11px] text-[#9ffad0]">
        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#00e87b]" />
        {data?.safetyNote ?? "Extracted domains, URLs, and IP addresses are never contacted automatically."}
      </div>

      {/* Controls */}
      <div className="xray-card space-y-3 rounded-xl p-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-zinc-500" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={isRegex ? "Regex e.g. api|token|\\.so$" : "Search strings, URLs, offsets, sources..."}
              className="w-full rounded-lg border border-white/10 bg-[#060809] py-2 pl-9 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
            />
          </div>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 font-mono text-[10px] uppercase text-zinc-300">
            <input
              type="checkbox"
              checked={isRegex}
              onChange={(e) => setIsRegex(e.target.checked)}
              className="accent-[#00e87b]"
            />
            Regex
          </label>
          <select
            value={sourceType}
            onChange={(e) => setSourceType(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#060809] px-3 py-2 font-mono text-[11px] text-zinc-200"
          >
            <option value="all">All Sources</option>
            <option value="apk">APK</option>
            <option value="static">DEX / Static</option>
            <option value="binary">Native Binary</option>
            <option value="evidence">REA Evidence</option>
          </select>
          <div className="inline-flex rounded-lg border border-white/10 bg-[#060809] p-0.5">
            {[
              { id: "table" as const, icon: List, label: "Table" },
              { id: "groups" as const, icon: Layers, label: "Groups" },
              { id: "graph" as const, icon: Network, label: "Graph" },
            ].map((v) => {
              const Icon = v.icon;
              return (
                <button
                  key={v.id}
                  onClick={() => setView(v.id)}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                    view === v.id ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400 hover:text-zinc-100"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {v.label}
                </button>
              );
            })}
          </div>
        </div>

        {data?.regexError && (
          <div className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 font-mono text-[11px] text-rose-200">
            Regex error: {data.regexError}
          </div>
        )}

        {/* 15 Category Filter Pills */}
        <div className="flex flex-wrap gap-1.5">
          {CATEGORIES.map((c) => {
            const cnt =
              c.id === "all"
                ? Object.values(data?.categoryCounts ?? {}).reduce((a, b) => a + b, 0)
                : data?.categoryCounts[c.id] ?? 0;
            return (
              <button
                key={c.id}
                onClick={() => setCategory(c.id)}
                className={`rounded-lg border px-2.5 py-1 font-mono text-[10px] transition ${
                  category === c.id
                    ? "border-[#00e87b]/40 bg-[#00e87b]/15 text-[#66f5b0]"
                    : "border-white/8 bg-[#060809] text-zinc-400 hover:text-zinc-100"
                }`}
              >
                {c.label} <span className="ml-1 opacity-60">{cnt}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* VIEW: TABLE */}
      {view === "table" && (
        <div className="xray-card overflow-hidden rounded-xl">
          <div className="max-h-[34rem] overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-white/8 bg-[#0b0e11] font-mono text-[10px] uppercase text-zinc-400">
                <tr>
                  <th className="w-8 px-3 py-3"></th>
                  <th className="px-3 py-3">Category</th>
                  <th className="px-3 py-3">Source</th>
                  <th className="px-3 py-3">Offset</th>
                  <th className="px-3 py-3">Value</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/6 font-mono text-[11px]">
                {data?.items.length ? (
                  data.items.map((item) => (
                    <tr key={item.id} className="hover:bg-white/[0.02]">
                      <td className="px-3 py-2">
                        <input
                          type="checkbox"
                          checked={selectedIds.has(item.id)}
                          onChange={() => toggleSelect(item.id)}
                          className="accent-[#00e87b]"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <span className={`whitespace-nowrap rounded border px-1.5 py-0.5 text-[10px] uppercase ${CAT_BADGE(item.category)}`}>
                          {item.category}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-sans text-zinc-300">
                        <div>{item.sourceName}</div>
                        <div className="font-mono text-[10px] text-zinc-500">
                          {item.sourceType}
                          {item.sourceType === "evidence" && (
                            <button
                              onClick={() => onOpenEvidence(item.sourceId)}
                              className="ml-2 text-[#66f5b0] hover:underline"
                            >
                              evidence
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-[#00e87b]">
                        {item.offset !== null ? `0x${item.offset.toString(16)}` : "—"}
                      </td>
                      <td className="max-w-xl break-all px-3 py-2 text-zinc-200">
                        <HighlightText text={item.value} query={query} isRegex={isRegex} />
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5} className="px-4 py-12 text-center font-sans text-zinc-500">
                      No matching extracted strings found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* VIEW: GROUPS */}
      {view === "groups" && (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {data?.groups.map((g) => (
            <button
              key={g.groupKey}
              onClick={() => {
                setCategory(g.category);
                setView("table");
              }}
              className="xray-card xray-card-hover rounded-xl p-4 text-left"
            >
              <div className="flex items-center justify-between">
                <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${CAT_BADGE(g.category)}`}>
                  {g.category}
                </span>
                <span className="font-mono text-sm font-bold text-[#00e87b]">{g.count}</span>
              </div>
              <div className="mt-2 truncate font-mono text-xs text-zinc-100">{g.groupKey}</div>
              <div className="mt-1 truncate text-[11px] text-zinc-500">{g.sample}</div>
              <div className="mt-2 text-[10px] text-zinc-500">Sources: {g.sources.slice(0, 3).join(", ")}</div>
            </button>
          ))}
        </div>
      )}

      {/* VIEW: RELATIONSHIP GRAPH */}
      {view === "graph" && (
        <div className="xray-card space-y-3 rounded-xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-display text-sm font-semibold text-zinc-100">
              Entity Relationship Map ({layoutGraph.nodes.length} nodes · {layoutGraph.edges.length} links)
            </div>
            <div className="flex flex-wrap gap-3 font-mono text-[10px] text-zinc-400">
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-[#00e87b]" /> Source</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-[#f59e0b]" /> Domain</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-[#38bdf8]" /> Library</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-[#f43f5e]" /> Component</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-[#a1a1aa]" /> Package</span>
            </div>
          </div>

          <div className="overflow-auto rounded-xl border border-white/8 bg-[#050708]">
            {layoutGraph.nodes.length === 0 ? (
              <div className="py-16 text-center text-xs text-zinc-500">
                Scan an APK, binary, or JS app to populate relationship links.
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${layoutGraph.width} ${layoutGraph.height}`}
                className="min-w-[700px] w-full"
              >
                {layoutGraph.edges.map((e, i) => {
                  const highlighted = activeNodeId === e.from || activeNodeId === e.to;
                  return (
                    <line
                      key={i}
                      x1={e.fromPos.x}
                      y1={e.fromPos.y}
                      x2={e.toPos.x}
                      y2={e.toPos.y}
                      stroke={highlighted ? "#00e87b" : "rgba(255,255,255,0.12)"}
                      strokeWidth={highlighted ? 1.8 : 1}
                    />
                  );
                })}
                {layoutGraph.nodes.map((n) => {
                  const active = activeNodeId === n.id;
                  const color = nodeColor(n.kind);
                  return (
                    <g
                      key={n.id}
                      transform={`translate(${n.x}, ${n.y})`}
                      className="cursor-pointer"
                      onClick={() => setActiveNodeId(active ? null : n.id)}
                    >
                      <circle r={n.kind === "source" ? 9 : 6} fill={color} opacity={active ? 1 : 0.85} />
                      <text
                        x={n.kind === "source" ? -14 : 12}
                        y={4}
                        textAnchor={n.kind === "source" ? "end" : "start"}
                        fill={active ? "#ffffff" : "#d4d4d8"}
                        fontSize="11"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {n.label.length > 28 ? `${n.label.slice(0, 26)}…` : n.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
