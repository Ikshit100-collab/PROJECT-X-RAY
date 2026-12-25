import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { XRayConfig } from "../config.js";
import type { XRayStore } from "../store.js";
import type { ExtIntelConfigPublic, ExtIntelProviderId, ExtIntelProviderPublic } from "./types.js";

const SETTINGS_KEY = "xray_ext_intel_config_v1";

interface EncryptedSecret {
  iv: string;
  tag: string;
  ct: string;
}

interface StoredExtConfig {
  cacheTtlHours: number;
  enabled: Partial<Record<ExtIntelProviderId, boolean>>;
  keys: Partial<Record<"nvd" | "virustotal", EncryptedSecret>>;
  updatedAt: string;
}

function getMasterKey(dataDir: string): { key: Buffer; source: "env:XRAY_MASTER_KEY" | "local-keyfile" } {
  const envKey = process.env.XRAY_MASTER_KEY?.trim();
  if (envKey) {
    return { key: createHash("sha256").update(envKey, "utf8").digest(), source: "env:XRAY_MASTER_KEY" };
  }
  const keyPath = join(dataDir, ".xray-master-key");
  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath, "utf8").trim();
    if (/^[0-9a-f]{64}$/i.test(raw)) return { key: Buffer.from(raw, "hex"), source: "local-keyfile" };
  }
  const fresh = randomBytes(32);
  writeFileSync(keyPath, fresh.toString("hex"), { encoding: "utf8", mode: 0o600 });
  try { chmodSync(keyPath, 0o600); } catch {}
  return { key: fresh, source: "local-keyfile" };
}

function encryptSecret(plaintext: string, key: Buffer): EncryptedSecret {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv: iv.toString("base64"), tag: tag.toString("base64"), ct: ct.toString("base64") };
}

function decryptSecret(enc: EncryptedSecret, key: Buffer): string | null {
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(enc.iv, "base64"));
    decipher.setAuthTag(Buffer.from(enc.tag, "base64"));
    return Buffer.concat([decipher.update(Buffer.from(enc.ct, "base64")), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

function maskKey(key: string): string {
  const t = key.trim();
  return t.length <= 4 ? "••••" : `••••${t.slice(-4)}`;
}

function readStored(store: XRayStore): StoredExtConfig {
  const raw = store.getSetting(SETTINGS_KEY);
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as StoredExtConfig;
      if (parsed && typeof parsed === "object") return parsed;
    } catch {}
  }
  return {
    cacheTtlHours: 6,
    enabled: {
      osv: true,
      nvd: true,
      virustotal: false, // Opt-in only with authorized user key
      packages: true,
      "android-docs": true,
    },
    keys: {},
    updatedAt: new Date().toISOString(),
  };
}

function writeStored(store: XRayStore, cfg: StoredExtConfig): void {
  store.setSetting(SETTINGS_KEY, JSON.stringify(cfg));
}

function envKey(provider: "nvd" | "virustotal"): string | null {
  if (provider === "nvd") return process.env.NVD_API_KEY?.trim() || null;
  return process.env.VIRUSTOTAL_API_KEY?.trim() || null;
}

export function resolveExtIntelRuntime(config: XRayConfig, store: XRayStore) {
  const stored = readStored(store);
  const { key: masterKey } = getMasterKey(config.dataDir);
  const getKey = (p: "nvd" | "virustotal"): { value: string | null; source: "none" | "env" | "encrypted-db" } => {
    const enc = stored.keys?.[p];
    const dbVal = enc ? decryptSecret(enc, masterKey) : null;
    if (dbVal) return { value: dbVal, source: "encrypted-db" };
    const envVal = envKey(p);
    if (envVal) return { value: envVal, source: "env" };
    return { value: null, source: "none" };
  };
  return {
    cacheTtlMs: Math.max(1, Math.min(168, stored.cacheTtlHours || 6)) * 3600 * 1000,
    cacheTtlHours: Math.max(1, Math.min(168, stored.cacheTtlHours || 6)),
    isEnabled: (id: ExtIntelProviderId): boolean => {
      if (id === "android-docs") return stored.enabled?.["android-docs"] ?? true;
      if (id === "virustotal") return stored.enabled?.virustotal ?? false;
      return stored.enabled?.[id] ?? true;
    },
    nvdKey: getKey("nvd"),
    vtKey: getKey("virustotal"),
    stored,
  };
}

export function getPublicExtIntelConfig(config: XRayConfig, store: XRayStore): ExtIntelConfigPublic {
  const rt = resolveExtIntelRuntime(config, store);
  const { source } = getMasterKey(config.dataDir);

  const providers: ExtIntelProviderPublic[] = [
    {
      id: "osv",
      label: "OSV Vulnerability Database",
      description: "Public open-source vulnerability database (api.osv.dev) for npm, Maven, PyPI, Go, NuGet, and more.",
      enabled: rt.isEnabled("osv"),
      requiresKey: false,
      hasKey: false,
      keySource: "none",
      keyPreview: null,
      rateLimitLabel: "30 req / 60s",
      dataSentPolicy: "Sends only package ecosystem, name, and version strings.",
      sourceHomeUrl: "https://osv.dev",
    },
    {
      id: "nvd",
      label: "National Vulnerability Database (NVD)",
      description: "NIST NVD v2.0 CVE catalog. Optional API key raises upstream rate limits.",
      enabled: rt.isEnabled("nvd"),
      requiresKey: false,
      hasKey: Boolean(rt.nvdKey.value),
      keySource: rt.nvdKey.source,
      keyPreview: rt.nvdKey.value ? maskKey(rt.nvdKey.value) : null,
      rateLimitLabel: rt.nvdKey.value ? "45 req / 30s (keyed)" : "5 req / 30s (public)",
      dataSentPolicy: "Sends only CVE IDs or keyword strings.",
      sourceHomeUrl: "https://nvd.nist.gov",
    },
    {
      id: "virustotal",
      label: "VirusTotal API (Hash-Only)",
      description: "Optional authorized reputation lookup strictly by SHA-256 hash. NEVER uploads APK or binary files.",
      enabled: rt.isEnabled("virustotal"),
      requiresKey: true,
      hasKey: Boolean(rt.vtKey.value),
      keySource: rt.vtKey.source,
      keyPreview: rt.vtKey.value ? maskKey(rt.vtKey.value) : null,
      rateLimitLabel: "4 req / 60s (free tier safe cap)",
      dataSentPolicy: "Sends ONLY the 64-char SHA-256 digest after explicit approval. Never uploads files.",
      sourceHomeUrl: "https://www.virustotal.com",
    },
    {
      id: "packages",
      label: "Public Package Registries",
      description: "Metadata lookups on npm, Maven Central, and PyPI (latest version, license, homepage).",
      enabled: rt.isEnabled("packages"),
      requiresKey: false,
      hasKey: false,
      keySource: "none",
      keyPreview: null,
      rateLimitLabel: "30 req / 60s",
      dataSentPolicy: "Sends only public package names.",
      sourceHomeUrl: "https://docs.npmjs.com",
    },
    {
      id: "android-docs",
      label: "Android Developer Documentation",
      description: "Offline curated official developer.android.com reference for permissions, manifest flags, and SDK levels.",
      enabled: rt.isEnabled("android-docs"),
      requiresKey: false,
      hasKey: false,
      keySource: "none",
      keyPreview: null,
      rateLimitLabel: "Unlimited (offline)",
      dataSentPolicy: "Zero outbound network requests.",
      sourceHomeUrl: "https://developer.android.com",
    },
  ];

  return {
    cacheTtlHours: rt.cacheTtlHours,
    fileUploadAllowed: false,
    encryption: { algorithm: "aes-256-gcm", keySource: source },
    providers,
    cacheStats: store.getExtIntelCacheStats(),
    updatedAt: rt.stored.updatedAt ?? null,
  };
}

export function saveExtIntelConfig(
  config: XRayConfig,
  store: XRayStore,
  patch: {
    cacheTtlHours?: number;
    enabled?: Partial<Record<ExtIntelProviderId, boolean>>;
    providerKey?: { provider: "nvd" | "virustotal"; apiKey: string };
  }
): ExtIntelConfigPublic {
  const cur = readStored(store);
  if (typeof patch.cacheTtlHours === "number") {
    cur.cacheTtlHours = Math.max(1, Math.min(168, Math.round(patch.cacheTtlHours)));
  }
  if (patch.enabled) {
    cur.enabled = { ...cur.enabled, ...patch.enabled };
  }
  if (patch.providerKey && patch.providerKey.apiKey.trim()) {
    const { key: masterKey } = getMasterKey(config.dataDir);
    cur.keys = {
      ...cur.keys,
      [patch.providerKey.provider]: encryptSecret(patch.providerKey.apiKey.trim(), masterKey),
    };
  }
  cur.updatedAt = new Date().toISOString();
  writeStored(store, cur);
  return getPublicExtIntelConfig(config, store);
}

export function deleteExtIntelKey(
  config: XRayConfig,
  store: XRayStore,
  provider: "nvd" | "virustotal"
): ExtIntelConfigPublic {
  const cur = readStored(store);
  if (cur.keys?.[provider]) {
    delete cur.keys[provider];
    cur.updatedAt = new Date().toISOString();
    writeStored(store, cur);
  }
  return getPublicExtIntelConfig(config, store);
}
