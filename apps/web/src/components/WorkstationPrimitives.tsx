import React, { useRef, useState } from "react";
import { Check, ChevronDown, ChevronRight, Copy, Terminal } from "lucide-react";

/**
 * Interactive drag-to-resize horizontal split pane (Radare2 / ANY.RUN workstation pattern).
 * Double-click the divider to reset to defaultLeftPct.
 */
export function SplitPane({
  left,
  right,
  defaultLeftPct = 28,
  minLeftPct = 18,
  maxLeftPct = 52,
  className = "",
}: {
  left: React.ReactNode;
  right: React.ReactNode;
  defaultLeftPct?: number;
  minLeftPct?: number;
  maxLeftPct?: number;
  className?: string;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [leftPct, setLeftPct] = useState(defaultLeftPct);
  const draggingRef = useRef(false);

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    draggingRef.current = true;
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!draggingRef.current || !containerRef.current) return;
    const rect = containerRef.current.getBoundingClientRect();
    const raw = ((e.clientX - rect.left) / rect.width) * 100;
    setLeftPct(Math.max(minLeftPct, Math.min(maxLeftPct, raw)));
  };

  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    draggingRef.current = false;
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // Ignore
    }
  };

  return (
    <div ref={containerRef} className={`flex flex-col gap-3 lg:flex-row lg:gap-0 ${className}`}>
      <div className="min-w-0 lg:shrink-0" style={{ flexBasis: `${leftPct}%` }}>
        {left}
      </div>
      <div
        role="separator"
        aria-orientation="vertical"
        title="Drag to resize panels · Double-click to reset"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onDoubleClick={() => setLeftPct(defaultLeftPct)}
        className="ws-resizer hidden w-1.5 shrink-0 cursor-col-resize rounded-full lg:mx-2 lg:block"
      />
      <div className="min-w-0 flex-1">{right}</div>
    </div>
  );
}

/**
 * Collapsible technical inspection panel for data-dense analyst views.
 */
export function CollapsibleSection({
  title,
  badge,
  defaultOpen = true,
  accent = "cyan",
  children,
  rightSlot,
}: {
  title: string;
  badge?: string | number;
  defaultOpen?: boolean;
  accent?: "green" | "cyan" | "red" | "amber";
  children: React.ReactNode;
  rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const dotColor =
    accent === "red"
      ? "bg-rose-400"
      : accent === "amber"
      ? "bg-amber-400"
      : accent === "green"
      ? "bg-[#00e87b]"
      : "bg-cyan-400";

  return (
    <div className="xray-card overflow-hidden rounded-lg">
      <div className="flex items-center justify-between gap-2 border-b border-slate-700/35 bg-[#0b121e]/90 px-3.5 py-2">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
        >
          {open ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
          )}
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotColor}`} />
          <span className="truncate font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-200">
            {title}
          </span>
          {badge !== undefined && (
            <span className="rounded border border-slate-700/60 bg-[#080d15] px-1.5 py-0.5 font-mono text-[9.5px] text-slate-400">
              {badge}
            </span>
          )}
        </button>
        {rightSlot}
      </div>
      {open && <div className="p-3.5">{children}</div>}
    </div>
  );
}

export interface TerminalLogLine {
  ts?: string;
  level: "info" | "ok" | "warn" | "err" | "ev";
  source: string;
  message: string;
}

/**
 * Terminal-inspired output console (Radare2 / Lab7 style).
 */
export function TerminalOutput({
  title = "xray://analysis-stream",
  lines,
  maxHeight = "max-h-56",
}: {
  title?: string;
  lines: TerminalLogLine[];
  maxHeight?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    const text = lines.map((l) => `${l.ts ? `[${l.ts}] ` : ""}[${l.level.toUpperCase()}] ${l.source}: ${l.message}`).join("\n");
    void navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const levelColor = (lvl: TerminalLogLine["level"]) => {
    if (lvl === "ok") return "text-[#00e87b]";
    if (lvl === "ev") return "text-cyan-400";
    if (lvl === "warn") return "text-amber-400";
    if (lvl === "err") return "text-rose-400";
    return "text-slate-400";
  };

  return (
    <div className="ws-terminal overflow-hidden rounded-lg">
      <div className="flex items-center justify-between border-b border-cyan-500/15 bg-[#0a101a] px-3 py-1.5">
        <div className="flex items-center gap-2 font-mono text-[10px] text-cyan-300/90">
          <Terminal className="h-3 w-3 text-[#00e87b]" />
          <span>{title}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-[9.5px] text-slate-500">{lines.length} lines</span>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded border border-slate-700/60 px-1.5 py-0.5 font-mono text-[9px] text-slate-400 hover:border-cyan-400/40 hover:text-slate-200"
          >
            {copied ? <Check className="h-2.5 w-2.5 text-[#00e87b]" /> : <Copy className="h-2.5 w-2.5" />}
            {copied ? "OK" : "COPY"}
          </button>
        </div>
      </div>
      <div className={`${maxHeight} overflow-y-auto p-3 font-mono text-[10.5px] leading-relaxed`}>
        {lines.length === 0 ? (
          <div className="text-slate-500">xray&gt; idle — awaiting analysis telemetry…</div>
        ) : (
          lines.map((l, i) => (
            <div key={i} className="flex gap-2 whitespace-pre-wrap break-all">
              {l.ts && <span className="shrink-0 text-slate-600">{l.ts}</span>}
              <span className={`shrink-0 font-semibold uppercase ${levelColor(l.level)}`}>
                [{l.level}]
              </span>
              <span className="shrink-0 text-slate-400">{l.source}:</span>
              <span className="text-slate-200">{l.message}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export interface TreeNode {
  id: string;
  label: string;
  meta?: string;
  tone?: "green" | "cyan" | "red" | "amber" | "slate";
  children?: TreeNode[];
  onClick?: () => void;
}

/**
 * Interactive collapsible process/artifact hierarchy tree (ANY.RUN inspired).
 */
export function ProcessTreeView({ roots }: { roots: TreeNode[] }) {
  return (
    <div className="space-y-1 font-mono text-[11px]">
      {roots.map((n) => (
        <TreeItem key={n.id} node={n} depth={0} />
      ))}
    </div>
  );
}

function TreeItem({ node, depth }: { node: TreeNode; depth: number }) {
  const [expanded, setExpanded] = useState(depth < 2);
  const hasChildren = Boolean(node.children && node.children.length > 0);
  const dot =
    node.tone === "red"
      ? "bg-rose-400"
      : node.tone === "amber"
      ? "bg-amber-400"
      : node.tone === "green"
      ? "bg-[#00e87b]"
      : node.tone === "cyan"
      ? "bg-cyan-400"
      : "bg-slate-500";

  return (
    <div>
      <div
        className="flex items-center gap-1.5 rounded px-2 py-1 transition hover:bg-white/[0.04]"
        style={{ paddingLeft: `${depth * 16 + 6}px` }}
      >
        {hasChildren ? (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="text-slate-500 hover:text-slate-200"
          >
            {expanded ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          </button>
        ) : (
          <span className="inline-block w-3 text-center text-slate-600">└</span>
        )}
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
        {node.onClick ? (
          <button
            type="button"
            onClick={node.onClick}
            className="truncate text-left text-slate-200 hover:text-cyan-300"
          >
            {node.label}
          </button>
        ) : (
          <span className="truncate text-slate-200">{node.label}</span>
        )}
        {node.meta && (
          <span className="ml-auto shrink-0 rounded bg-[#080d15] px-1.5 py-0.5 text-[9.5px] text-slate-400">
            {node.meta}
          </span>
        )}
      </div>
      {hasChildren && expanded && (
        <div className="border-l border-slate-700/35" style={{ marginLeft: `${depth * 16 + 13}px` }}>
          {node.children!.map((child) => (
            <TreeItem key={child.id} node={child} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}
