import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  FileSearch,
  GitCompare,
  HelpCircle,
  KeyRound,
  Loader2,
  Send,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../api";
import type { CopilotContextSummary, CopilotMessage, CopilotProviderId } from "../types";

export const COPILOT_QUICK_PROMPTS: Array<{ label: string; prompt: string; group: string }> = [
  { label: "Investigation Summary", prompt: "Generate a full investigation summary distinguishing observed facts, hypotheses, and evidence gaps.", group: "summary" },
  { label: "Explain Manifest", prompt: "Explain the Android manifest configuration, debuggable/backup/cleartext flags, SDK versions, and exported components.", group: "manifest" },
  { label: "Suspicious Permissions", prompt: "Explain the declared dangerous permissions and suspicious permission combinations without assuming maliciousness.", group: "permissions" },
  { label: "DEX & Binary Metadata", prompt: "Explain the DEX file metadata, binary headers, architecture, sections, entropy, and symbols.", group: "dex_binary" },
  { label: "Library Dependencies", prompt: "Explain the native libraries, DLL/dylib dependencies, and package imports discovered in this target.", group: "libraries" },
  { label: "Security Findings", prompt: "Summarize the security findings, risk score formula, severity breakdown, file locations, and remediations.", group: "security" },
  { label: "Compare Versions", prompt: "Compare the two selected application versions and highlight added permissions, changed exported components, and new security findings.", group: "compare" },
  { label: "Discovered API Usage", prompt: "Explain discovered API usage including reflection, cryptography, WebView indicators, and extracted domains.", group: "api_usage" },
  { label: "Explain Evidence", prompt: "Walk me through the recorded technical evidence IDs, file hashes, entropy readings, and string offsets.", group: "evidence" },
  { label: "Unknowns & Gaps", prompt: "What cannot be determined from current static evidence and what additional tools would resolve those gaps?", group: "gaps" },
];

const PROVIDER_LABELS: Record<CopilotProviderId, string> = {
  deterministic: "Offline Analyst",
  gemini: "Gemini",
  "openai-compat": "OpenAI / Compat",
  anthropic: "Claude",
};

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return (
        <strong key={idx} className="font-semibold text-zinc-100">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code key={idx} className="rounded bg-white/[0.07] px-1.5 py-0.5 font-mono text-[11px] text-[#7ef7be]">
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith("*") && part.endsWith("*") && part.length > 2) {
      return (
        <em key={idx} className="italic text-zinc-400">
          {part.slice(1, -1)}
        </em>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

function FormattedCopilotMessage({ content }: { content: string }) {
  const lines = content.split("\n");
  return (
    <div className="space-y-1.5 text-xs leading-relaxed text-zinc-200">
      {lines.map((line, i) => {
        const trimmed = line.trim();
        if (!trimmed) return <div key={i} className="h-1" />;

        if (trimmed.startsWith("### ")) {
          return (
            <h3 key={i} className="pt-1 font-display text-sm font-semibold text-zinc-50">
              {renderInlineMarkdown(trimmed.slice(4))}
            </h3>
          );
        }
        if (trimmed.startsWith("#### ")) {
          const title = trimmed.slice(5);
          const isFacts = /fact|observed/i.test(title);
          const isHyp = /hypothes|infer/i.test(title);
          const isGap = /gap|unknown|limit|insufficient/i.test(title);
          const cls = isFacts
            ? "border-[#00e87b]/25 bg-[#00e87b]/8 text-[#7ef7be]"
            : isHyp
            ? "border-amber-400/25 bg-amber-500/8 text-amber-300"
            : isGap
            ? "border-sky-400/25 bg-sky-500/8 text-sky-300"
            : "border-white/10 bg-white/[0.03] text-zinc-200";
          const Icon = isFacts ? CheckCircle2 : isHyp ? AlertTriangle : isGap ? HelpCircle : Sparkles;
          return (
            <div key={i} className={`mt-2 flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider ${cls}`}>
              <Icon className="h-3.5 w-3.5 shrink-0" />
              {title}
            </div>
          );
        }
        if (trimmed.startsWith("> ")) {
          return (
            <div key={i} className="rounded-md border-l-2 border-amber-400/60 bg-amber-500/8 px-3 py-1.5 text-[11px] text-amber-200">
              {renderInlineMarkdown(trimmed.slice(2))}
            </div>
          );
        }
        if (line.startsWith("  - ") || line.startsWith("    - ")) {
          return (
            <div key={i} className="flex gap-2 pl-5 text-[11.5px] text-zinc-300">
              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-zinc-500" />
              <span className="min-w-0 flex-1 break-words">{renderInlineMarkdown(trimmed.slice(2))}</span>
            </div>
          );
        }
        if (trimmed.startsWith("- ")) {
          return (
            <div key={i} className="flex gap-2 pl-1.5 text-xs text-zinc-200">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#00e87b]/70" />
              <span className="min-w-0 flex-1 break-words">{renderInlineMarkdown(trimmed.slice(2))}</span>
            </div>
          );
        }
        return (
          <p key={i} className="break-words text-zinc-200">
            {renderInlineMarkdown(trimmed)}
          </p>
        );
      })}
    </div>
  );
}

export function CopilotChat({
  projectId,
  projectName,
  comparisonId,
  initialMessages,
  activeProvider,
  onOpenEvidence,
  onContextUpdated,
  onOpenSettings,
  compact = false,
}: {
  projectId?: string | null;
  projectName?: string | null;
  comparisonId?: string | null;
  initialMessages?: CopilotMessage[];
  activeProvider?: CopilotProviderId;
  onOpenEvidence?: (evidenceId: string) => void;
  onContextUpdated?: (summary: CopilotContextSummary) => void;
  onOpenSettings?: () => void;
  compact?: boolean;
}) {
  const [messages, setMessages] = useState<CopilotMessage[]>(initialMessages ?? []);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [loadingThread, setLoadingThread] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [contextSummary, setContextSummary] = useState<CopilotContextSummary | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setError(null);
    if (projectId) {
      setLoadingThread(true);
      void api
        .copilotThread(projectId)
        .then((res) => {
          setMessages(res.messages);
          setContextSummary(res.contextSummary);
          onContextUpdated?.(res.contextSummary);
        })
        .catch(() => {
          setMessages(initialMessages ?? []);
        })
        .finally(() => setLoadingThread(false));
    } else {
      setMessages([]);
      void api
        .copilotContextSummary(null, comparisonId)
        .then((s) => {
          setContextSummary(s);
          onContextUpdated?.(s);
        })
        .catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, comparisonId]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, busy]);

  const sendQuestion = async (rawQ: string) => {
    const q = rawQ.trim();
    if (!q || busy) return;
    setError(null);
    setInput("");
    setBusy(true);
    try {
      const res = await api.copilotAsk({
        projectId: projectId ?? null,
        comparisonId: comparisonId ?? null,
        question: q,
      });
      setMessages((prev) => [...prev, res.userMessage, res.assistantMessage]);
      setContextSummary(res.contextSummary);
      onContextUpdated?.(res.contextSummary);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach X-RAY COPILOT.");
    } finally {
      setBusy(false);
    }
  };

  const handleClear = async () => {
    if (!projectId) {
      setMessages([]);
      return;
    }
    if (!window.confirm("Clear X-RAY COPILOT conversation history for this investigation?")) return;
    try {
      await api.copilotClearThread(projectId);
      setMessages([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to clear thread.");
    }
  };

  const handleCopy = (msg: CopilotMessage) => {
    void navigator.clipboard.writeText(msg.content);
    setCopiedId(msg.id);
    setTimeout(() => setCopiedId((prev) => (prev === msg.id ? null : prev)), 1500);
  };

  const displayProvider = activeProvider ?? contextSummary ? (activeProvider ?? "deterministic") : "deterministic";

  return (
    <div className={`xray-card flex flex-col overflow-hidden rounded-xl ${compact ? "h-full" : "h-[38rem]"}`}>
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/8 bg-[#090d11]/90 px-4 py-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#00e87b]/35 bg-[#00e87b]/12 text-[#00e87b]">
            <Bot className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-display text-xs font-bold tracking-wide text-zinc-100">X-RAY COPILOT</span>
              <span className="rounded border border-[#00e87b]/25 bg-[#00e87b]/10 px-1.5 py-0.5 font-mono text-[9px] uppercase text-[#66f5b0]">
                {PROVIDER_LABELS[displayProvider]}
              </span>
            </div>
            <div className="truncate font-mono text-[10px] text-zinc-500">
              {projectName || contextSummary?.projectName || "Workspace Overview"} · Static-Only · Never Executed
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {onOpenSettings && (
            <button
              type="button"
              onClick={onOpenSettings}
              title="Configure AI Provider & Encrypted Keys"
              className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-zinc-900/70 px-2.5 py-1 font-mono text-[10px] text-zinc-300 transition hover:border-[#00e87b]/35 hover:text-[#66f5b0]"
            >
              <KeyRound className="h-3 w-3" />
              Provider
            </button>
          )}
          {messages.length > 0 && (
            <button
              type="button"
              onClick={handleClear}
              title="Clear conversation"
              className="rounded-lg border border-white/10 bg-zinc-900/70 p-1.5 text-zinc-400 transition hover:border-rose-500/35 hover:text-rose-300"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Live Scope Strip */}
      {contextSummary && (
        <div className="flex flex-wrap items-center gap-2 border-b border-white/6 bg-[#06090c] px-4 py-1.5 font-mono text-[10px] text-zinc-400">
          <span className="inline-flex items-center gap-1 text-[#66f5b0]">
            <FileSearch className="h-3 w-3" />
            {contextSummary.counts.evidence} ev
          </span>
          <span>• {contextSummary.counts.apkAnalyses} APK</span>
          <span>• {contextSummary.counts.staticAnalyses} DEX</span>
          <span>• {contextSummary.counts.binaryAnalyses} bin</span>
          <span>• {contextSummary.counts.findings} findings</span>
          {contextSummary.riskScore && (
            <span className="inline-flex items-center gap-1 rounded border border-amber-400/20 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
              <ShieldAlert className="h-2.5 w-2.5" />
              {contextSummary.riskScore.score}/100 {contextSummary.riskScore.band}
            </span>
          )}
          {contextSummary.comparisonLabel && (
            <span className="inline-flex items-center gap-1 rounded border border-sky-400/20 bg-sky-500/10 px-1.5 py-0.5 text-sky-300">
              <GitCompare className="h-2.5 w-2.5" />
              {contextSummary.comparisonLabel}
            </span>
          )}
        </div>
      )}

      {/* Messages */}
      <div className="flex-1 space-y-3 overflow-y-auto p-4">
        {loadingThread ? (
          <div className="flex h-full items-center justify-center gap-2 text-xs text-zinc-400">
            <Loader2 className="h-4 w-4 animate-spin text-[#00e87b]" />
            Loading investigation evidence & thread…
          </div>
        ) : messages.length === 0 ? (
          <div className="space-y-4 py-4">
            <div className="rounded-xl border border-[#00e87b]/20 bg-[#00e87b]/6 p-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#7ef7be]">
                <Sparkles className="h-4 w-4" />
                Evidence-Grounded Investigation Assistant
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-300">
                Ask questions about actual PROJECT X-RAY results. Every response cites real evidence IDs and file locations, separates{" "}
                <strong className="text-[#7ef7be]">Observed Facts</strong> from{" "}
                <strong className="text-amber-300">Hypotheses</strong> and{" "}
                <strong className="text-sky-300">Evidence Gaps</strong>, and never claims to have executed software.
              </p>
            </div>
            <div>
              <div className="mb-2 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                Suggested Investigation Prompts
              </div>
              <div className="flex flex-wrap gap-1.5">
                {COPILOT_QUICK_PROMPTS.slice(0, compact ? 6 : 10).map((qp) => (
                  <button
                    key={qp.label}
                    type="button"
                    onClick={() => void sendQuestion(qp.prompt)}
                    className="rounded-lg border border-white/10 bg-[#060809] px-2.5 py-1.5 text-left text-[11px] text-zinc-300 transition hover:border-[#00e87b]/40 hover:bg-[#00e87b]/8 hover:text-[#a6fbd2]"
                  >
                    {qp.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          messages.map((m) => (
            <div
              key={m.id}
              className={`rounded-xl border px-4 py-3 ${
                m.role === "user"
                  ? "ml-auto max-w-[85%] border-[#00e87b]/30 bg-[#00e87b]/12 text-xs text-[#e8fff3]"
                  : "max-w-[96%] border-white/8 bg-[#060809] text-zinc-200"
              }`}
            >
              {m.role === "user" ? (
                <div className="whitespace-pre-wrap leading-relaxed">{m.content}</div>
              ) : (
                <>
                  <FormattedCopilotMessage content={m.content} />
                  {/* Footer: Metadata badges, citations & copy */}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-white/8 pt-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[9px] uppercase text-zinc-400">
                        {PROVIDER_LABELS[m.mode] ?? m.mode}
                        {m.metadata?.modelUsed ? ` · ${m.metadata.modelUsed}` : ""}
                      </span>
                      {typeof m.metadata?.factsCount === "number" && (
                        <span className="rounded bg-[#00e87b]/10 px-1.5 py-0.5 font-mono text-[9px] text-[#66f5b0]">
                          {m.metadata.factsCount} facts
                        </span>
                      )}
                      {typeof m.metadata?.hypothesesCount === "number" && m.metadata.hypothesesCount > 0 && (
                        <span className="rounded bg-amber-500/12 px-1.5 py-0.5 font-mono text-[9px] text-amber-300">
                          {m.metadata.hypothesesCount} hypotheses
                        </span>
                      )}
                      {typeof m.metadata?.unknownsCount === "number" && m.metadata.unknownsCount > 0 && (
                        <span className="rounded bg-sky-500/12 px-1.5 py-0.5 font-mono text-[9px] text-sky-300">
                          {m.metadata.unknownsCount} gaps
                        </span>
                      )}
                      {m.citedEvidenceIds.map((id) => (
                        <button
                          key={id}
                          type="button"
                          onClick={() => onOpenEvidence?.(id)}
                          title={`Inspect evidence ${id}`}
                          className="rounded border border-[#00e87b]/30 bg-[#00e87b]/10 px-1.5 py-0.5 font-mono text-[9px] text-[#66f5b0] transition hover:bg-[#00e87b]/20"
                        >
                          {id.slice(0, 14)}…
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopy(m)}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[9px] text-zinc-500 hover:bg-white/[0.06] hover:text-zinc-200"
                    >
                      {copiedId === m.id ? <Check className="h-3 w-3 text-[#00e87b]" /> : <Copy className="h-3 w-3" />}
                      {copiedId === m.id ? "Copied" : "Copy"}
                    </button>
                  </div>
                </>
              )}
            </div>
          ))
        )}

        {busy && (
          <div className="inline-flex items-center gap-2 rounded-lg border border-white/8 bg-[#060809] px-3 py-2 text-xs text-zinc-300">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#00e87b]" />
            Correlating real evidence, manifest flags, DEX/binary metadata & findings…
          </div>
        )}

        {error && (
          <div className="rounded-lg border border-rose-500/35 bg-rose-950/50 px-3 py-2 text-xs text-rose-200">
            {error}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Compact prompt chips above input when chatting */}
      {messages.length > 0 && !compact && (
        <div className="flex gap-1.5 overflow-x-auto border-t border-white/6 bg-[#070a0d] px-3 py-1.5">
          {COPILOT_QUICK_PROMPTS.slice(0, 7).map((qp) => (
            <button
              key={qp.label}
              type="button"
              onClick={() => void sendQuestion(qp.prompt)}
              className="shrink-0 rounded-md border border-white/8 bg-zinc-900/70 px-2 py-1 text-[10px] text-zinc-400 transition hover:border-[#00e87b]/35 hover:text-[#7ef7be]"
            >
              {qp.label}
            </button>
          ))}
        </div>
      )}

      {/* Composer */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuestion(input);
        }}
        className="flex gap-2 border-t border-white/8 bg-[#090d11]/90 p-3"
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about manifest flags, DEX/binary metadata, permissions, findings, or version diffs…"
          className="flex-1 rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-[#00e87b] focus:outline-none"
        />
        <button
          type="submit"
          disabled={busy || !input.trim()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Send className="h-3.5 w-3.5" />
          Ask
        </button>
      </form>
    </div>
  );
}
