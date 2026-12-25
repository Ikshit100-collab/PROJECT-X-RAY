import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { XRayConfig } from "../config.js";
import type { XRayStore } from "../store.js";
import type { CopilotProviderId } from "../types.js";

const SETTINGS_KEY = "xray_copilot_providers_v1";

interface EncryptedSecret {
  iv: string;
  tag: string;
  ct: string;
}

interface StoredProviderEntry {
  model?: string;
  baseUrl?: string;
  apiKeyEnc?: EncryptedSecret;
}

interface StoredCopilotConfig {
  activeProvider: CopilotProviderId;
  providers: Partial<Record<Exclude<CopilotProviderId, "deterministic">, StoredProviderEntry>>;
  updatedAt: string;
}

export interface ProviderPublicInfo {
  id: CopilotProviderId;
  label: string;
  description: string;
  requiresKey: boolean;
  hasKey: boolean;
  keySource: "none" | "env" | "encrypted-db";
  keyPreview: string | null;
  model: string;
  baseUrl: string | null;
  defaultModel: string;
  defaultBaseUrl: string | null;
}

export interface CopilotProvidersPublicResponse {
  activeProvider: CopilotProviderId;
  encryption: {
    algorithm: "aes-256-gcm";
    keySource: "env:XRAY_MASTER_KEY" | "local-keyfile";
  };
  providers: ProviderPublicInfo[];
  updatedAt: string | null;
}

export interface ResolvedProviderRuntime {
  provider: CopilotProviderId;
  model: string | null;
  baseUrl: string | null;
  apiKey: string | null;
  keySource: "none" | "env" | "encrypted-db";
}

function getMasterKey(dataDir: string): { key: Buffer; source: "env:XRAY_MASTER_KEY" | "local-keyfile" } {
  const envKey = process.env.XRAY_MASTER_KEY?.trim();
  if (envKey) {
    return {
      key: createHash("sha256").update(envKey, "utf8").digest(),
      source: "env:XRAY_MASTER_KEY",
    };
  }
  const keyPath = join(dataDir, ".xray-master-key");
  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath, "utf8").trim();
    if (/^[0-9a-f]{64}$/i.test(raw)) {
      return { key: Buffer.from(raw, "hex"), source: "local-keyfile" };
    }
  }
  const fresh = randomBytes(32);
  writeFileSync(keyPath, fresh.toString("hex"), { encoding: "utf8", mode: 0o600 });
  try {
    chmodSync(keyPath, 0o600);
  } catch {
    // Windows ACLs govern file mode
  }
  return { key: fresh, source: "local-keyfile" };
}

function encryptSecret(plaintext: string, key: Buffer): EncryptedSecret {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ct: ct.toString("base64"),
  };
}

function decryptSecret(enc: EncryptedSecret, key: Buffer): string | null {
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(enc.iv, "base64"));
    decipher.setAuthTag(Buffer.from(enc.tag, "base64"));
    const pt = Buffer.concat([decipher.update(Buffer.from(enc.ct, "base64")), decipher.final()]);
    return pt.toString("utf8");
  } catch {
    return null;
  }
}

function maskKey(key: string): string {
  const trimmed = key.trim();
  if (trimmed.length <= 4) return "••••";
  return `••••${trimmed.slice(-4)}`;
}

function readStoredConfig(store: XRayStore): StoredCopilotConfig | null {
  const raw = store.getSetting(SETTINGS_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as StoredCopilotConfig;
    if (!parsed || typeof parsed !== "object") return null;
    return parsed;
  } catch {
    return null;
  }
}

function writeStoredConfig(store: XRayStore, cfg: StoredCopilotConfig): void {
  store.setSetting(SETTINGS_KEY, JSON.stringify(cfg));
}

function envKeyFor(provider: CopilotProviderId, config: XRayConfig): string | null {
  if (provider === "gemini") return config.copilot.geminiApiKey || process.env.GEMINI_API_KEY?.trim() || null;
  if (provider === "openai-compat") return config.copilot.openaiApiKey || process.env.OPENAI_API_KEY?.trim() || null;
  if (provider === "anthropic") return process.env.ANTHROPIC_API_KEY?.trim() || null;
  return null;
}

export function resolveActiveProvider(config: XRayConfig, store: XRayStore, overrideProvider?: CopilotProviderId): ResolvedProviderRuntime {
  const stored = readStoredConfig(store);
  const { key: masterKey } = getMasterKey(config.dataDir);
  const desired: CopilotProviderId = overrideProvider ?? stored?.activeProvider ?? config.copilot.provider ?? "deterministic";

  if (desired === "deterministic") {
    return { provider: "deterministic", model: null, baseUrl: null, apiKey: null, keySource: "none" };
  }

  const entry = stored?.providers?.[desired];
  const dbKey = entry?.apiKeyEnc ? decryptSecret(entry.apiKeyEnc, masterKey) : null;
  const eKey = envKeyFor(desired, config);
  const apiKey = dbKey || eKey || null;
  const keySource: ResolvedProviderRuntime["keySource"] = dbKey ? "encrypted-db" : eKey ? "env" : "none";

  if (desired === "gemini") {
    return {
      provider: "gemini",
      model: entry?.model?.trim() || config.copilot.geminiModel || "gemini-2.5-flash",
      baseUrl: "https://generativelanguage.googleapis.com/v1beta",
      apiKey,
      keySource,
    };
  }
  if (desired === "anthropic") {
    return {
      provider: "anthropic",
      model: entry?.model?.trim() || process.env.ANTHROPIC_MODEL?.trim() || "claude-3-5-sonnet-latest",
      baseUrl: (entry?.baseUrl?.trim() || process.env.ANTHROPIC_BASE_URL?.trim() || "https://api.anthropic.com").replace(/\/+$/, ""),
      apiKey,
      keySource,
    };
  }
  return {
    provider: "openai-compat",
    model: entry?.model?.trim() || config.copilot.openaiModel || "gpt-4o-mini",
    baseUrl: (entry?.baseUrl?.trim() || config.copilot.openaiBaseUrl || "https://api.openai.com/v1").replace(/\/+$/, ""),
    apiKey,
    keySource,
  };
}

export function getPublicProvidersConfig(config: XRayConfig, store: XRayStore): CopilotProvidersPublicResponse {
  const stored = readStoredConfig(store);
  const { key: masterKey, source: encryptionSource } = getMasterKey(config.dataDir);
  const active = resolveActiveProvider(config, store);

  const infoFor = (
    id: CopilotProviderId,
    label: string,
    description: string,
    requiresKey: boolean,
    defaultModel: string,
    defaultBaseUrl: string | null
  ): ProviderPublicInfo => {
    if (id === "deterministic") {
      return {
        id,
        label,
        description,
        requiresKey: false,
        hasKey: false,
        keySource: "none",
        keyPreview: null,
        model: "evidence-rules-v2",
        baseUrl: null,
        defaultModel: "evidence-rules-v2",
        defaultBaseUrl: null,
      };
    }
    const entry = stored?.providers?.[id];
    const dbKey = entry?.apiKeyEnc ? decryptSecret(entry.apiKeyEnc, masterKey) : null;
    const eKey = envKeyFor(id, config);
    const activeKey = dbKey || eKey;
    return {
      id,
      label,
      description,
      requiresKey,
      hasKey: Boolean(activeKey),
      keySource: dbKey ? "encrypted-db" : eKey ? "env" : "none",
      keyPreview: activeKey ? maskKey(activeKey) : null,
      model: entry?.model?.trim() || defaultModel,
      baseUrl: entry?.baseUrl?.trim() || defaultBaseUrl,
      defaultModel,
      defaultBaseUrl,
    };
  };

  return {
    activeProvider: active.provider,
    encryption: {
      algorithm: "aes-256-gcm",
      keySource: encryptionSource,
    },
    providers: [
      infoFor(
        "deterministic",
        "Offline Evidence Analyst",
        "Built-in zero-network analyst that answers directly from stored APK, DEX, binary, security, and comparison evidence.",
        false,
        "evidence-rules-v2",
        null
      ),
      infoFor(
        "gemini",
        "Google Gemini",
        "Uses Google's Generative Language REST API with strict evidence-grounding system instructions.",
        true,
        config.copilot.geminiModel || "gemini-2.5-flash",
        "https://generativelanguage.googleapis.com/v1beta"
      ),
      infoFor(
        "openai-compat",
        "OpenAI / Compatible (Ollama, vLLM, Groq, etc.)",
        "Works with OpenAI or any local/cloud /chat/completions endpoint. Keys optional only for local unauthenticated endpoints.",
        true,
        config.copilot.openaiModel || "gpt-4o-mini",
        config.copilot.openaiBaseUrl || "https://api.openai.com/v1"
      ),
      infoFor(
        "anthropic",
        "Anthropic Claude",
        "Uses Anthropic's /v1/messages API with strict evidence-grounding system instructions.",
        true,
        process.env.ANTHROPIC_MODEL?.trim() || "claude-3-5-sonnet-latest",
        (process.env.ANTHROPIC_BASE_URL?.trim() || "https://api.anthropic.com").replace(/\/+$/, "")
      ),
    ],
    updatedAt: stored?.updatedAt ?? null,
  };
}

export function saveCopilotProviderConfig(
  config: XRayConfig,
  store: XRayStore,
  patch: {
    activeProvider: CopilotProviderId;
    provider?: Exclude<CopilotProviderId, "deterministic">;
    model?: string;
    baseUrl?: string;
    apiKey?: string;
  }
): CopilotProvidersPublicResponse {
  const existing: StoredCopilotConfig = readStoredConfig(store) ?? {
    activeProvider: patch.activeProvider,
    providers: {},
    updatedAt: new Date().toISOString(),
  };

  existing.activeProvider = patch.activeProvider;
  existing.updatedAt = new Date().toISOString();

  if (patch.provider) {
    const prev = existing.providers[patch.provider] ?? {};
    const next: StoredProviderEntry = { ...prev };
    if (typeof patch.model === "string" && patch.model.trim()) {
      next.model = patch.model.trim().slice(0, 120);
    }
    if (typeof patch.baseUrl === "string") {
      const cleaned = patch.baseUrl.trim().replace(/\/+$/, "");
      if (cleaned) {
        const u = new URL(cleaned);
        if (u.protocol !== "https:" && u.protocol !== "http:") {
          throw new Error("Base URL must use http:// or https://");
        }
        next.baseUrl = cleaned.slice(0, 300);
      } else {
        delete next.baseUrl;
      }
    }
    if (typeof patch.apiKey === "string" && patch.apiKey.trim()) {
      const { key: masterKey } = getMasterKey(config.dataDir);
      next.apiKeyEnc = encryptSecret(patch.apiKey.trim(), masterKey);
    }
    existing.providers[patch.provider] = next;
  }

  writeStoredConfig(store, existing);
  return getPublicProvidersConfig(config, store);
}

export function deleteStoredProviderKey(
  config: XRayConfig,
  store: XRayStore,
  provider: Exclude<CopilotProviderId, "deterministic">
): CopilotProvidersPublicResponse {
  const existing = readStoredConfig(store);
  if (existing?.providers?.[provider]) {
    delete existing.providers[provider]!.apiKeyEnc;
    existing.updatedAt = new Date().toISOString();
    writeStoredConfig(store, existing);
  }
  return getPublicProvidersConfig(config, store);
}

export async function callLlmProvider(
  runtime: ResolvedProviderRuntime,
  systemPrompt: string,
  userPrompt: string,
  history: Array<{ role: "user" | "assistant"; content: string }> = []
): Promise<string> {
  if (runtime.provider === "gemini") {
    if (!runtime.apiKey) throw new Error("Gemini API key is not configured.");
    const model = runtime.model || "gemini-2.5-flash";
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const contents = [
      ...history.slice(-6).map((h) => ({
        role: h.role === "assistant" ? "model" : "user",
        parts: [{ text: h.content.slice(0, 3000) }],
      })),
      { role: "user", parts: [{ text: userPrompt }] },
    ];
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": runtime.apiKey,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents,
        generationConfig: { temperature: 0.15, maxOutputTokens: 1600 },
      }),
      signal: AbortSignal.timeout(45_000),
    });
    if (!res.ok) throw new Error(`Gemini HTTP ${res.status}`);
    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const text = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? "").join("").trim();
    if (!text) throw new Error("Empty response from Gemini API.");
    return text;
  }

  if (runtime.provider === "anthropic") {
    if (!runtime.apiKey) throw new Error("Anthropic API key is not configured.");
    const baseUrl = runtime.baseUrl || "https://api.anthropic.com";
    const model = runtime.model || "claude-3-5-sonnet-latest";
    const messages = [
      ...history.slice(-6).map((h) => ({ role: h.role, content: h.content.slice(0, 3000) })),
      { role: "user" as const, content: userPrompt },
    ];
    const res = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": runtime.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model,
        max_tokens: 1600,
        temperature: 0.15,
        system: systemPrompt,
        messages,
      }),
      signal: AbortSignal.timeout(45_000),
    });
    if (!res.ok) throw new Error(`Anthropic HTTP ${res.status}`);
    const data = (await res.json()) as {
      content?: Array<{ type?: string; text?: string }>;
    };
    const text = data.content?.filter((c) => c.type === "text").map((c) => c.text ?? "").join("").trim();
    if (!text) throw new Error("Empty response from Anthropic API.");
    return text;
  }

  if (runtime.provider === "openai-compat") {
    const baseUrl = runtime.baseUrl || "https://api.openai.com/v1";
    const model = runtime.model || "gpt-4o-mini";
    const isLocalEndpoint = /^https?:\/\/(127\.0\.0\.1|localhost|\:\:1)(:\d+)?(\/|$)/i.test(baseUrl);
    if (!runtime.apiKey && !isLocalEndpoint) {
      throw new Error("API key is not configured for this OpenAI-compatible endpoint.");
    }
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (runtime.apiKey) headers.Authorization = `Bearer ${runtime.apiKey}`;
    const messages = [
      { role: "system", content: systemPrompt },
      ...history.slice(-6).map((h) => ({ role: h.role, content: h.content.slice(0, 3000) })),
      { role: "user", content: userPrompt },
    ];
    const res = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model,
        temperature: 0.15,
        messages,
      }),
      signal: AbortSignal.timeout(45_000),
    });
    if (!res.ok) throw new Error(`LLM endpoint HTTP ${res.status}`);
    const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const text = data.choices?.[0]?.message?.content?.trim();
    if (!text) throw new Error("Empty response from OpenAI-compatible endpoint.");
    return text;
  }

  throw new Error(`Unsupported LLM provider: ${runtime.provider}`);
}

export async function testProviderConnection(
  config: XRayConfig,
  store: XRayStore,
  overrideProvider?: CopilotProviderId
): Promise<{ ok: boolean; provider: CopilotProviderId; model: string | null; latencyMs: number; message: string }> {
  const start = Date.now();
  const runtime = resolveActiveProvider(config, store, overrideProvider);
  if (runtime.provider === "deterministic") {
    return {
      ok: true,
      provider: "deterministic",
      model: "evidence-rules-v2",
      latencyMs: Date.now() - start,
      message: "Offline Evidence Analyst is always ready. Zero network calls required.",
    };
  }
  try {
    const reply = await callLlmProvider(
      runtime,
      "Respond with exactly: XRAY_OK",
      "Health check ping. Reply with XRAY_OK only.",
      []
    );
    return {
      ok: true,
      provider: runtime.provider,
      model: runtime.model,
      latencyMs: Date.now() - start,
      message: `Connected cleanly (${reply.slice(0, 40)}).`,
    };
  } catch (err) {
    return {
      ok: false,
      provider: runtime.provider,
      model: runtime.model,
      latencyMs: Date.now() - start,
      message: err instanceof Error ? err.message : "Connection test failed.",
    };
  }
}
