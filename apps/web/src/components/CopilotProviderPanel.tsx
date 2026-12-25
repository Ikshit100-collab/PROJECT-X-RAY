import React, { useEffect, useState } from "react";
import { Bot, CheckCircle2, KeyRound, Loader2, Lock, PlugZap, Trash2, XCircle } from "lucide-react";
import { api } from "../api";
import type { CopilotProviderId, CopilotProvidersPublicResponse } from "../types";

export function CopilotProviderPanel({
  onToast,
  onChanged,
}: {
  onToast: (kind: "ok" | "err", text: string) => void;
  onChanged?: (active: CopilotProviderId) => void;
}) {
  const [cfg, setCfg] = useState<CopilotProvidersPublicResponse | null>(null);
  const [selected, setSelected] = useState<CopilotProviderId>("deterministic");
  const [model, setModel] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; latencyMs: number; message: string } | null>(null);

  const load = async () => {
    try {
      const res = await api.copilotProviders();
      setCfg(res);
      setSelected(res.activeProvider);
      const info = res.providers.find((p) => p.id === res.activeProvider);
      setModel(info?.model ?? "");
      setBaseUrl(info?.baseUrl ?? "");
      onChanged?.(res.activeProvider);
    } catch {
      // Ignore if backend unavailable
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selectProvider = (id: CopilotProviderId) => {
    setSelected(id);
    setApiKeyInput("");
    setTestResult(null);
    const info = cfg?.providers.find((p) => p.id === id);
    setModel(info?.model ?? "");
    setBaseUrl(info?.baseUrl ?? "");
  };

  const activeInfo = cfg?.providers.find((p) => p.id === selected) ?? null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setTestResult(null);
    try {
      const res = await api.copilotSaveConfig({
        activeProvider: selected,
        provider: selected === "deterministic" ? undefined : selected,
        model: selected === "deterministic" ? undefined : model.trim() || undefined,
        baseUrl: selected === "openai-compat" || selected === "anthropic" ? baseUrl.trim() : undefined,
        apiKey: selected === "deterministic" ? undefined : apiKeyInput.trim() || undefined,
      });
      setCfg(res);
      setApiKeyInput("");
      onChanged?.(res.activeProvider);
      onToast("ok", `X-RAY COPILOT switched to ${selected}. Keys remain encrypted at rest.`);
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to save AI provider config.");
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteKey = async () => {
    if (selected === "deterministic") return;
    if (!window.confirm(`Remove the stored encrypted API key for ${selected}?`)) return;
    try {
      const res = await api.copilotDeleteKey(selected);
      setCfg(res);
      onToast("ok", `Removed stored key for ${selected}.`);
    } catch (err) {
      onToast("err", err instanceof Error ? err.message : "Failed to delete stored key.");
    }
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.copilotTestProvider(selected);
      setTestResult({ ok: res.ok, latencyMs: res.latencyMs, message: res.message });
    } catch (err) {
      setTestResult({ ok: false, latencyMs: 0, message: err instanceof Error ? err.message : "Test failed." });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="xray-card space-y-5 rounded-xl p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#00e87b]/30 bg-[#00e87b]/10 text-[#00e87b]">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <h2 className="font-display text-sm font-semibold text-zinc-100">X-RAY COPILOT — AI Provider & Key Vault</h2>
            <p className="font-mono text-[10px] text-zinc-500">
              AES-256-GCM encrypted at rest · Plaintext keys are never returned to the browser
            </p>
          </div>
        </div>
        {cfg && (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#00e87b]/25 bg-[#00e87b]/10 px-2.5 py-1 font-mono text-[10px] uppercase text-[#66f5b0]">
            <Lock className="h-3 w-3" />
            {cfg.encryption.algorithm} · {cfg.encryption.keySource}
          </span>
        )}
      </div>

      {/* Provider cards */}
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
        {cfg?.providers.map((p) => {
          const isSelected = selected === p.id;
          const isActive = cfg.activeProvider === p.id;
          return (
            <button
              key={p.id}
              type="button"
              onClick={() => selectProvider(p.id)}
              className={`rounded-xl border p-3.5 text-left transition ${
                isSelected
                  ? "border-[#00e87b]/45 bg-[#00e87b]/10"
                  : "border-white/8 bg-[#060809] hover:border-white/20"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="truncate text-xs font-semibold text-zinc-100">{p.label.split(" ")[0]}</span>
                {isActive && (
                  <span className="rounded bg-[#00e87b]/20 px-1.5 py-0.5 font-mono text-[9px] uppercase text-[#7ef7be]">
                    Active
                  </span>
                )}
              </div>
              <div className="mt-1 line-clamp-2 text-[10.5px] leading-snug text-zinc-400">{p.description}</div>
              <div className="mt-2 font-mono text-[9.5px] text-zinc-500">
                {!p.requiresKey ? (
                  <span className="text-[#66f5b0]">Zero-key offline</span>
                ) : p.hasKey ? (
                  <span className="text-[#66f5b0]">Key: {p.keyPreview} ({p.keySource})</span>
                ) : (
                  <span className="text-amber-400">No key configured</span>
                )}
              </div>
            </button>
          );
        })}
      </div>

      {/* Provider configuration form */}
      <form onSubmit={handleSave} className="space-y-4 rounded-xl border border-white/8 bg-[#060809] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold text-zinc-100">{activeInfo?.label ?? selected}</div>
          {activeInfo?.requiresKey && activeInfo.keySource === "encrypted-db" && (
            <button
              type="button"
              onClick={handleDeleteKey}
              className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 font-mono text-[10px] text-rose-300 hover:bg-rose-500/20"
            >
              <Trash2 className="h-3 w-3" />
              Delete Stored Key
            </button>
          )}
        </div>

        {selected !== "deterministic" && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">Model ID</label>
              <input
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder={activeInfo?.defaultModel ?? ""}
                className="mt-1 w-full rounded-lg border border-white/10 bg-[#0b0e11] px-3 py-2 font-mono text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
              />
            </div>
            <div>
              <label className="block font-mono text-[10px] uppercase text-zinc-400">
                API Key {activeInfo?.hasKey ? `(configured: ${activeInfo.keyPreview})` : "(write-only, encrypted)"}
              </label>
              <div className="relative mt-1">
                <KeyRound className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500" />
                <input
                  type="password"
                  autoComplete="new-password"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder={activeInfo?.hasKey ? "Leave blank to keep existing key" : "Paste API key to encrypt & store"}
                  className="w-full rounded-lg border border-white/10 bg-[#0b0e11] py-2 pl-8 pr-3 font-mono text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
                />
              </div>
            </div>
            {(selected === "openai-compat" || selected === "anthropic") && (
              <div className="sm:col-span-2">
                <label className="block font-mono text-[10px] uppercase text-zinc-400">
                  Base URL {selected === "openai-compat" ? "(e.g. OpenAI, Ollama http://127.0.0.1:11434/v1)" : ""}
                </label>
                <input
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder={activeInfo?.defaultBaseUrl ?? ""}
                  className="mt-1 w-full rounded-lg border border-white/10 bg-[#0b0e11] px-3 py-2 font-mono text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
                />
              </div>
            )}
          </div>
        )}

        {testResult && (
          <div
            className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
              testResult.ok
                ? "border-[#00e87b]/30 bg-[#00e87b]/10 text-[#9ffad0]"
                : "border-rose-500/30 bg-rose-950/50 text-rose-200"
            }`}
          >
            {testResult.ok ? <CheckCircle2 className="h-4 w-4 text-[#00e87b]" /> : <XCircle className="h-4 w-4 text-rose-400" />}
            <span className="flex-1">{testResult.message}</span>
            {testResult.latencyMs > 0 && <span className="font-mono text-[10px] opacity-75">{testResult.latencyMs} ms</span>}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:opacity-50"
          >
            {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Save & Activate Provider
          </button>
          <button
            type="button"
            disabled={testing}
            onClick={() => void handleTest()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-zinc-900 px-3.5 py-2 text-xs text-zinc-200 transition hover:border-[#00e87b]/35 hover:text-[#66f5b0] disabled:opacity-50"
          >
            {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlugZap className="h-3.5 w-3.5" />}
            Test Connection
          </button>
        </div>
      </form>
    </div>
  );
}
