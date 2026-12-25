import React, { useEffect, useMemo, useRef, useState } from "react";
import cytoscape, { type Core } from "cytoscape";
import {
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  File,
  Folder,
  Maximize2,
  Network,
  RefreshCw,
  Search,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { formatBytes } from "../components/ui";

type VisualModule =
  | "components"
  | "packages"
  | "libraries"
  | "permissions"
  | "domains"
  | "tree"
  | "findings"
  | "sections"
  | "comparisons"
  | "timeline";

interface VisualNode {
  id: string;
  label: string;
  kind: string;
  meta: Record<string, string | number | boolean | null>;
}

interface VisualEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

interface GraphDataset {
  nodes: VisualNode[];
  edges: VisualEdge[];
  relations: string[];
  emptyReason: string | null;
}

interface FileTreeNode {
  name: string;
  path: string;
  kind: "root" | "dir" | "file" | "section";
  size?: number;
  meta?: string;
  children: FileTreeNode[];
}

interface VisualIntelData {
  generatedAt: string;
  graphs: {
    components: GraphDataset;
    packages: GraphDataset;
    libraries: GraphDataset;
    permissions: GraphDataset;
    domains: GraphDataset;
  };
  fileTrees: FileTreeNode[];
  findingsDistribution: Array<{ severity: string; count: number }>;
  binarySections: Array<{
    binaryName: string;
    binaryId: string;
    format: string;
    sections: Array<{ name: string; size: number; fileOffset: number; entropy: number | null; flags: string[] }>;
  }>;
  comparisonCharts: Array<{
    id: string;
    label: string;
    added: number;
    removed: number;
    modified: number;
    unchanged: number;
  }>;
  timeline: Array<{
    id: string;
    timestamp: string;
    kind: string;
    title: string;
    detail: string;
    status: string;
  }>;
  disclaimer: string;
}

const NODE_COLORS: Record<string, string> = {
  app: "#00e87b",
  binary: "#00e87b",
  component: "#f43f5e",
  permission: "#f59e0b",
  risk: "#ef4444",
  package: "#a78bfa",
  library: "#38bdf8",
  domain: "#fbbf24",
  url: "#fb923c",
};

function TreeItem({ node, depth = 0 }: { node: FileTreeNode; depth?: number }) {
  const [open, setOpen] = useState(depth < 1);
  const hasChildren = node.children.length > 0;
  return (
    <div>
      <div
        onClick={() => hasChildren && setOpen((v) => !v)}
        className={`flex items-center justify-between gap-2 rounded-md px-2 py-1 text-xs ${
          hasChildren ? "cursor-pointer hover:bg-white/[0.04]" : "hover:bg-white/[0.02]"
        }`}
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
      >
        <div className="flex min-w-0 items-center gap-1.5">
          {hasChildren ? (
            open ? <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-500" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
          ) : (
            <span className="w-3.5 shrink-0" />
          )}
          {hasChildren ? (
            <Folder className="h-3.5 w-3.5 shrink-0 text-[#00e87b]" />
          ) : (
            <File className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
          )}
          <span className="truncate font-mono text-[11px] text-zinc-200">{node.name}</span>
          {node.meta && <span className="hidden truncate font-mono text-[10px] text-zinc-500 sm:inline">{node.meta}</span>}
        </div>
        {node.size !== undefined && (
          <span className="shrink-0 font-mono text-[10px] text-zinc-500">{formatBytes(node.size)}</span>
        )}
      </div>
      {hasChildren && open && (
        <div>
          {node.children.map((c) => (
            <TreeItem key={c.path} node={c} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

function CytoscapeForensicCanvas({
  dataset,
  title,
}: {
  dataset: GraphDataset;
  title: string;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const [search, setSearch] = useState("");
  const [activeRelation, setActiveRelation] = useState("all");
  const [selectedNode, setSelectedNode] = useState<{
    id: string;
    label: string;
    kind: string;
    meta: Record<string, string | number | boolean | null>;
    neighborsCount: number;
    collapsed: boolean;
  } | null>(null);
  const [collapsedIds, setCollapsedIds] = useState<Set<string>>(new Set());

  const visibleEdges = useMemo(
    () =>
      dataset.edges.filter((e) => activeRelation === "all" || e.relation === activeRelation),
    [dataset.edges, activeRelation]
  );

  useEffect(() => {
    setSelectedNode(null);
    setCollapsedIds(new Set());
    setActiveRelation("all");
  }, [title]);

  useEffect(() => {
    if (!containerRef.current || dataset.nodes.length === 0) return;

    const elements = [
      ...dataset.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label,
          kind: n.kind,
          meta: n.meta,
          color: NODE_COLORS[n.kind] ?? "#94a3b8",
        },
      })),
      ...visibleEdges.map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          label: e.relation,
        },
      })),
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            label: "data(label)",
            color: "#e4e4e7",
            "font-family": "JetBrains Mono, monospace",
            "font-size": "9px",
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: 24,
            height: 24,
            "border-width": 1.5,
            "border-color": "rgba(255,255,255,0.2)",
          },
        },
        {
          selector: "node[kind = 'app'], node[kind = 'binary']",
          style: {
            width: 34,
            height: 34,
            "font-size": "10px",
            "font-weight": "bold",
            "border-color": "#00e87b",
            "border-width": 2,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.2,
            "line-color": "rgba(255,255,255,0.18)",
            "target-arrow-color": "rgba(0,232,123,0.45)",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            "arrow-scale": 0.7,
            label: "data(label)",
            "font-size": "7px",
            color: "#71717a",
            "text-rotation": "autorotate",
            "font-family": "JetBrains Mono, monospace",
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 3,
            "border-color": "#ffffff",
          },
        },
        {
          selector: ".dimmed",
          style: {
            opacity: 0.16,
          },
        },
        {
          selector: ".highlighted",
          style: {
            opacity: 1,
            "line-color": "#00e87b",
            "target-arrow-color": "#00e87b",
            width: 2,
          },
        },
      ],
      layout: {
        name: "cose",
        animate: false,
        padding: 40,
        nodeRepulsion: () => 6500,
        idealEdgeLength: () => 110,
      },
      wheelSensitivity: 0.25,
    });

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      const neighbors = node.neighborhood();
      cy.elements().addClass("dimmed").removeClass("highlighted");
      node.removeClass("dimmed").addClass("highlighted");
      neighbors.removeClass("dimmed").addClass("highlighted");
      setSelectedNode({
        id: node.data("id"),
        label: node.data("label"),
        kind: node.data("kind"),
        meta: node.data("meta") ?? {},
        neighborsCount: node.neighborhood("node").length,
        collapsed: collapsedIds.has(node.data("id")),
      });
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        cy.elements().removeClass("dimmed").removeClass("highlighted");
        setSelectedNode(null);
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [dataset.nodes, visibleEdges]);

  // Search highlight & pan
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const q = search.trim().toLowerCase();
    if (!q) {
      cy.elements().removeClass("dimmed").removeClass("highlighted");
      return;
    }
    const matches = cy.nodes().filter((n) => String(n.data("label")).toLowerCase().includes(q));
    cy.elements().addClass("dimmed").removeClass("highlighted");
    matches.removeClass("dimmed").addClass("highlighted");
    matches.connectedEdges().removeClass("dimmed");
    if (matches.length > 0) {
      cy.animate({ center: { eles: matches }, duration: 250 });
    }
  }, [search]);

  const toggleExpandCollapse = () => {
    const cy = cyRef.current;
    if (!cy || !selectedNode) return;
    const node = cy.getElementById(selectedNode.id);
    const outNodes = node.outgoers("node");
    const outEdges = node.outgoers("edge");
    const next = new Set(collapsedIds);
    if (next.has(selectedNode.id)) {
      outNodes.style("display", "element");
      outEdges.style("display", "element");
      next.delete(selectedNode.id);
      setSelectedNode({ ...selectedNode, collapsed: false });
    } else {
      outNodes.style("display", "none");
      outEdges.style("display", "none");
      next.add(selectedNode.id);
      setSelectedNode({ ...selectedNode, collapsed: true });
    }
    setCollapsedIds(next);
  };

  const exportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const dataUrl = cy.png({ full: true, bg: "#050708", scale: 2 });
    const a = document.createElement("a");
    a.href = dataUrl;
    a.download = `xray-${title.toLowerCase().replace(/\s+/g, "-")}.png`;
    a.click();
  };

  if (dataset.nodes.length === 0) {
    return (
      <div className="xray-card flex h-80 flex-col items-center justify-center rounded-xl p-8 text-center">
        <Network className="h-9 w-9 text-zinc-600" />
        <div className="mt-3 text-sm font-semibold text-zinc-200">{title}</div>
        <p className="mt-1 max-w-md text-xs text-zinc-500">
          {dataset.emptyReason || "No verified relationships available for this graph yet."}
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <div className="xray-card flex flex-wrap items-center justify-between gap-2 rounded-xl px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Find node..."
              className="w-44 rounded-lg border border-white/10 bg-[#060809] py-1.5 pl-8 pr-2.5 font-mono text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
            />
          </div>
          <select
            value={activeRelation}
            onChange={(e) => setActiveRelation(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#060809] px-2.5 py-1.5 font-mono text-[11px] text-zinc-200"
          >
            <option value="all">All Relations ({dataset.edges.length})</option>
            {dataset.relations.map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
        </div>
        <div className="flex items-center gap-1.5">
          <button onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 1.25)} className="rounded-lg border border-white/10 bg-[#060809] p-1.5 text-zinc-300 hover:border-[#00e87b]/40" title="Zoom In">
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 0.8)} className="rounded-lg border border-white/10 bg-[#060809] p-1.5 text-zinc-300 hover:border-[#00e87b]/40" title="Zoom Out">
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <button onClick={() => cyRef.current?.fit(undefined, 36)} className="rounded-lg border border-white/10 bg-[#060809] p-1.5 text-zinc-300 hover:border-[#00e87b]/40" title="Fit Graph">
            <Maximize2 className="h-3.5 w-3.5" />
          </button>
          <button onClick={exportPng} className="inline-flex items-center gap-1.5 rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/12 px-2.5 py-1.5 font-mono text-[10px] uppercase text-[#66f5b0] hover:bg-[#00e87b]/20">
            <Download className="h-3 w-3" /> Export PNG
          </button>
        </div>
      </div>

      {/* Canvas + Node Inspector */}
      <div className="grid gap-4 lg:grid-cols-[1fr_280px]">
        <div
          ref={containerRef}
          className="h-[34rem] w-full rounded-xl border border-white/10 bg-[#050708]"
        />

        <div className="xray-card flex flex-col rounded-xl p-4">
          <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            Node Inspector
          </div>
          {!selectedNode ? (
            <div className="mt-8 text-center text-xs text-zinc-500">
              Click any node to inspect evidence metadata, highlight neighbors, or expand/collapse branches.
              <div className="mt-4 space-y-1.5 text-left font-mono text-[10px]">
                {Object.entries(NODE_COLORS).slice(0, 6).map(([k, c]) => (
                  <div key={k} className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: c }} />
                    <span className="uppercase text-zinc-400">{k}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="mt-3 space-y-3 text-xs">
              <div>
                <span className="rounded px-1.5 py-0.5 font-mono text-[10px] uppercase text-black font-semibold" style={{ backgroundColor: NODE_COLORS[selectedNode.kind] ?? "#94a3b8" }}>
                  {selectedNode.kind}
                </span>
                <div className="mt-2 break-all font-mono text-sm font-semibold text-zinc-100">
                  {selectedNode.label}
                </div>
                <div className="mt-1 font-mono text-[10px] text-zinc-500">
                  Connected neighbors: {selectedNode.neighborsCount}
                </div>
              </div>

              <button
                onClick={toggleExpandCollapse}
                className="w-full rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/10 py-1.5 font-mono text-[10px] uppercase text-[#66f5b0] hover:bg-[#00e87b]/20"
              >
                {selectedNode.collapsed ? "Expand Child Nodes" : "Collapse Child Nodes"}
              </button>

              <div className="space-y-1.5 border-t border-white/8 pt-3 font-mono text-[11px]">
                {Object.entries(selectedNode.meta).map(([k, v]) => (
                  <div key={k} className="rounded bg-[#060809] px-2.5 py-1.5">
                    <div className="text-[9px] uppercase text-zinc-500">{k}</div>
                    <div className="break-all text-zinc-200">{v === null ? "—" : String(v)}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function VisualIntelligencePage() {
  const [data, setData] = useState<VisualIntelData | null>(null);
  const [mod, setMod] = useState<VisualModule>("libraries");
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/visual/intelligence");
      if (res.ok) setData((await res.json()) as VisualIntelData);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const modules: Array<{ id: VisualModule; label: string }> = [
    { id: "libraries", label: "Native Libraries" },
    { id: "components", label: "App Components" },
    { id: "packages", label: "Package Graph" },
    { id: "permissions", label: "Permissions Map" },
    { id: "domains", label: "Domains & URLs" },
    { id: "tree", label: "File Tree" },
    { id: "findings", label: "Findings Chart" },
    { id: "sections", label: "Binary Sections" },
    { id: "comparisons", label: "Comparisons" },
    { id: "timeline", label: "Timeline" },
  ];

  const SEV_COLORS: Record<string, string> = {
    Critical: "#f43f5e",
    High: "#ef4444",
    Medium: "#f59e0b",
    Low: "#94a3b8",
    Info: "#00e87b",
  };

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            Cytoscape.js Digital Forensics Lab
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
            Visual Intelligence Workspace
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Interactive evidence-backed graphs, file trees, binary maps, and forensic timelines — zoom, pan, search, filter, and export PNG.
          </p>
        </div>
        <button
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3.5 py-2 text-xs text-zinc-200 hover:border-[#00e87b]/40"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh Graphs
        </button>
      </header>

      {/* 10 Module Tabs */}
      <div className="flex flex-wrap gap-1.5">
        {modules.map((m) => (
          <button
            key={m.id}
            onClick={() => setMod(m.id)}
            className={`rounded-lg border px-3 py-1.5 font-mono text-[11px] transition ${
              mod === m.id
                ? "border-[#00e87b]/40 bg-[#00e87b]/15 text-[#66f5b0]"
                : "border-white/8 bg-[#0b0e11] text-zinc-400 hover:text-zinc-100"
            }`}
          >
            {m.label}
          </button>
        ))}
      </div>

      {data && (
        <>
          {mod === "components" && <CytoscapeForensicCanvas dataset={data.graphs.components} title="Application Component Graph" />}
          {mod === "packages" && <CytoscapeForensicCanvas dataset={data.graphs.packages} title="Package Dependency Graph" />}
          {mod === "libraries" && <CytoscapeForensicCanvas dataset={data.graphs.libraries} title="Native Library Dependency Graph" />}
          {mod === "permissions" && <CytoscapeForensicCanvas dataset={data.graphs.permissions} title="Permission Relationship Graph" />}
          {mod === "domains" && <CytoscapeForensicCanvas dataset={data.graphs.domains} title="Domain and URL Graph" />}

          {mod === "tree" && (
            <div className="xray-card max-h-[36rem] overflow-auto rounded-xl p-4 space-y-2">
              {data.fileTrees.length === 0 ? (
                <div className="py-12 text-center text-xs text-zinc-500">No APK archives or binary section trees extracted yet.</div>
              ) : (
                data.fileTrees.map((t) => <TreeItem key={t.path} node={t} />)
              )}
            </div>
          )}

          {mod === "findings" && (
            <div className="xray-card rounded-xl p-5">
              <h3 className="font-display text-sm font-semibold text-zinc-100">Security Findings Distribution</h3>
              <div className="mt-4 h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.findingsDistribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                    <XAxis dataKey="severity" stroke="#71717a" fontSize={12} />
                    <YAxis stroke="#71717a" fontSize={12} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: "#0b0e11", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 8 }} />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {data.findingsDistribution.map((f) => <Cell key={f.severity} fill={SEV_COLORS[f.severity] || "#00e87b"} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {mod === "sections" && (
            <div className="space-y-4">
              {data.binarySections.length === 0 ? (
                <div className="xray-card rounded-xl p-12 text-center text-xs text-zinc-500">
                  No binaries analyzed yet. Open Binary Explorer to inspect an ELF, PE, or Mach-O file.
                </div>
              ) : (
                data.binarySections.map((b) => {
                  const total = Math.max(1, b.sections.reduce((s, x) => s + x.size, 0));
                  return (
                    <div key={b.binaryId} className="xray-card space-y-3 rounded-xl p-5">
                      <div className="flex items-center justify-between">
                        <span className="font-display text-sm font-semibold text-zinc-100">{b.binaryName}</span>
                        <span className="font-mono text-[10px] uppercase text-[#66f5b0]">{b.format}</span>
                      </div>
                      {/* Proportional visual layout bar */}
                      <div className="flex h-10 w-full overflow-hidden rounded-lg border border-white/10">
                        {b.sections.map((s, i) => {
                          const pct = Math.max(2, (s.size / total) * 100);
                          const ent = s.entropy ?? 0;
                          const bg = ent >= 7.2 ? "#ef4444" : ent >= 6.0 ? "#f59e0b" : ent > 1 ? "#00e87b" : "#3f3f46";
                          return (
                            <div
                              key={i}
                              title={`${s.name} — ${formatBytes(s.size)} (entropy ${s.entropy ?? "?"})`}
                              style={{ width: `${pct}%`, backgroundColor: bg, opacity: 0.72 }}
                              className="flex items-center justify-center overflow-hidden border-r border-black/50 px-1 font-mono text-[9px] font-bold text-black"
                            >
                              {pct > 7 ? s.name : ""}
                            </div>
                          );
                        })}
                      </div>
                      <div className="flex flex-wrap gap-2 font-mono text-[10px] text-zinc-400">
                        {b.sections.map((s, i) => (
                          <span key={i} className="rounded border border-white/8 bg-[#060809] px-2 py-0.5">
                            {s.name}: {formatBytes(s.size)} (ent {s.entropy ?? "?"})
                          </span>
                        ))}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          )}

          {mod === "comparisons" && (
            <div className="xray-card rounded-xl p-5">
              <h3 className="font-display text-sm font-semibold text-zinc-100">File Comparison Visualization</h3>
              {data.comparisonCharts.length === 0 ? (
                <div className="py-12 text-center text-xs text-zinc-500">
                  Run a comparison in Comparisons to visualize Added / Removed / Modified / Unchanged counts.
                </div>
              ) : (
                <div className="mt-4 h-72">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.comparisonCharts}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="label" stroke="#71717a" fontSize={10} />
                      <YAxis stroke="#71717a" fontSize={11} allowDecimals={false} />
                      <Tooltip contentStyle={{ backgroundColor: "#0b0e11", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 8 }} />
                      <Legend />
                      <Bar dataKey="added" fill="#00e87b" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="removed" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="modified" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="unchanged" fill="#52525b" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          )}

          {mod === "timeline" && (
            <div className="xray-card rounded-xl p-5">
              <div className="mb-4 flex items-center gap-2 font-display text-sm font-semibold text-zinc-100">
                <Clock className="h-4 w-4 text-[#00e87b]" />
                Investigation Timeline ({data.timeline.length} events)
              </div>
              <div className="relative space-y-3 border-l border-white/10 pl-5">
                {data.timeline.map((ev) => (
                  <div key={ev.id} className="relative rounded-lg border border-white/8 bg-[#060809] px-4 py-2.5">
                    <span className="absolute -left-[25px] top-3.5 h-2.5 w-2.5 rounded-full bg-[#00e87b] ring-4 ring-[#060809]" />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-zinc-100">{ev.title}</span>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {new Date(ev.timestamp).toLocaleString()}
                      </span>
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-zinc-400">{ev.detail}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
