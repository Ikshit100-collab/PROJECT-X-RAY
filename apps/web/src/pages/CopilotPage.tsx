import React, { useEffect, useState } from "react";
import { Bot, GitCompare, MessageSquare, ShieldCheck } from "lucide-react";
import { api } from "../api";
import { CopilotChat } from "../components/CopilotChat";
import type {
  CopilotContextSummary,
  CopilotConversationSummary,
  CopilotProviderId,
  ProjectSummary,
} from "../types";

export function CopilotPage({
  projects,
  initialProjectId,
  activeProvider,
  onOpenEvidence,
  onOpenSettings,
}: {
  projects: ProjectSummary[];
  initialProjectId?: string | null;
  activeProvider: CopilotProviderId;
  onOpenEvidence: (evidenceId: string) => void;
  onOpenSettings: () => void;
}) {
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectId ?? projects[0]?.id ?? "");
  const [selectedComparisonId, setSelectedComparisonId] = useState<string>("");
  const [comparisons, setComparisons] = useState<Array<{ id: string; kind: string; leftName: string; rightName: string; createdAt: string }>>([]);
  const [conversations, setConversations] = useState<CopilotConversationSummary[]>([]);
  const [ctxSummary, setCtxSummary] = useState<CopilotContextSummary | null>(null);

  useEffect(() => {
    void api.listComparisons().then((r) => setComparisons(r.comparisons)).catch(() => {});
    void api.copilotConversations().then((r) => setConversations(r.conversations)).catch(() => {});
  }, []);

  useEffect(() => {
    if (initialProjectId) setSelectedProjectId(initialProjectId);
  }, [initialProjectId]);

  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? null;

  return (
    <div className="mx-auto max-w-7xl space-y-5 xray-enter">
      {/* Page header */}
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
            <Bot className="h-3.5 w-3.5" />
            AI-Powered Reverse-Engineering Assistant
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">X-RAY COPILOT</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Strictly evidence-grounded assistant citing real manifest, DEX, binary, security, and comparison results.
          </p>
        </div>

        {/* Context Selectors */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#080b0e] px-3 py-2 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
          >
            <option value="">Workspace Overview (all targets)</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.targetType})
              </option>
            ))}
          </select>
          <select
            value={selectedComparisonId}
            onChange={(e) => setSelectedComparisonId(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#080b0e] px-3 py-2 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
          >
            <option value="">No Comparison Attached</option>
            {comparisons.map((c) => (
              <option key={c.id} value={c.id}>
                Diff: {c.leftName} vs {c.rightName}
              </option>
            ))}
          </select>
        </div>
      </header>

      <div className="grid gap-5 lg:grid-cols-[260px_1fr]">
        {/* Left Evidence Scope Rail */}
        <aside className="space-y-4">
          <div className="xray-card rounded-xl p-4">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-[#66f5b0]">
              <ShieldCheck className="h-3.5 w-3.5" />
              Active Evidence Scope
            </div>
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex justify-between text-zinc-400">
                <span>Target</span>
                <span className="max-w-[130px] truncate font-medium text-zinc-100">
                  {ctxSummary?.projectName ?? activeProject?.name ?? "Workspace"}
                </span>
              </div>
              <div className="flex justify-between text-zinc-400">
                <span>REA Evidence</span>
                <span className="font-mono text-zinc-100">{ctxSummary?.counts.evidence ?? 0}</span>
              </div>
              <div className="flex justify-between text-zinc-400">
                <span>APK Analyses</span>
                <span className="font-mono text-zinc-100">{ctxSummary?.counts.apkAnalyses ?? 0}</span>
              </div>
              <div className="flex justify-between text-zinc-400">
                <span>DEX Analyses</span>
                <span className="font-mono text-zinc-100">{ctxSummary?.counts.staticAnalyses ?? 0}</span>
              </div>
              <div className="flex justify-between text-zinc-400">
                <span>Binary Analyses</span>
                <span className="font-mono text-zinc-100">{ctxSummary?.counts.binaryAnalyses ?? 0}</span>
              </div>
              <div className="flex justify-between text-zinc-400">
                <span>Findings</span>
                <span className="font-mono text-zinc-100">{ctxSummary?.counts.findings ?? 0}</span>
              </div>
              <div className="flex justify-between text-zinc-400">
                <span>Open Unknowns</span>
                <span className="font-mono text-amber-300">{ctxSummary?.counts.unknowns ?? 0}</span>
              </div>
              {ctxSummary?.primarySha256 && (
                <div className="rounded border border-white/8 bg-[#060809] p-2 font-mono text-[9.5px] text-zinc-500">
                  SHA-256: <span className="break-all text-zinc-300">{ctxSummary.primarySha256.slice(0, 24)}…</span>
                </div>
              )}
              {selectedComparisonId && (
                <div className="flex items-center gap-1.5 rounded border border-sky-400/25 bg-sky-500/10 p-2 font-mono text-[9.5px] text-sky-300">
                  <GitCompare className="h-3 w-3 shrink-0" />
                  Version diff attached
                </div>
              )}
            </div>
            <div className="mt-3 rounded-lg border border-white/8 bg-[#060809] p-2.5 text-[10.5px] leading-snug text-zinc-400">
              <span className="font-semibold text-zinc-200">Truth Guardrails:</span> Static-only evidence. Never executes targets, never contacts extracted URLs, never invents findings.
            </div>
          </div>

          <div className="xray-card rounded-xl p-4">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-zinc-400">
              <MessageSquare className="h-3.5 w-3.5 text-[#00e87b]" />
              Recent Threads
            </div>
            <div className="mt-3 space-y-1.5">
              {conversations.length === 0 ? (
                <div className="text-[11px] text-zinc-500">No saved threads yet. Ask a question to start one.</div>
              ) : (
                conversations.slice(0, 6).map((c) => (
                  <button
                    key={c.projectId}
                    type="button"
                    onClick={() => setSelectedProjectId(c.projectId)}
                    className={`w-full rounded-lg border p-2.5 text-left transition ${
                      selectedProjectId === c.projectId
                        ? "border-[#00e87b]/35 bg-[#00e87b]/10"
                        : "border-white/6 bg-[#060809] hover:border-white/20"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[11px] font-semibold text-zinc-100">{c.projectName}</span>
                      <span className="font-mono text-[9px] text-zinc-500">{c.messageCount}</span>
                    </div>
                    <div className="mt-0.5 truncate text-[10px] text-zinc-500">{c.lastSnippet || "Conversation started"}</div>
                  </button>
                ))
              )}
            </div>
          </div>
        </aside>

        {/* Main Chat Area */}
        <CopilotChat
          projectId={selectedProjectId || null}
          projectName={activeProject?.name ?? "Workspace Overview"}
          comparisonId={selectedComparisonId || null}
          activeProvider={activeProvider}
          onOpenEvidence={onOpenEvidence}
          onContextUpdated={(s) => {
            setCtxSummary(s);
            void api.copilotConversations().then((r) => setConversations(r.conversations)).catch(() => {});
          }}
          onOpenSettings={onOpenSettings}
        />
      </div>
    </div>
  );
}
