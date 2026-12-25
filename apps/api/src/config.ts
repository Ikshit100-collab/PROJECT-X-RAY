import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const APP_ROOT = resolve(__dirname, "../../..");

export interface XRayConfig {
  host: string;
  port: number;
  dataDir: string;
  dbPath: string;
  artifactsDir: string;
  evidenceDir: string;
  webDistDir: string;
  maxUploadBytes: number;
  reaCommand: {
    command: string;
    args: string[];
    source: "env" | "npx-cache" | "global-npx";
    resolvedPath: string | null;
  };
  copilot: {
    provider: "gemini" | "openai-compat" | "deterministic";
    geminiApiKey: string | null;
    geminiModel: string;
    openaiBaseUrl: string;
    openaiApiKey: string | null;
    openaiModel: string;
  };
}

function discoverReaEntrypoint(): XRayConfig["reaCommand"] {
  const envPath = process.env.REA_BIN_PATH?.trim();
  if (envPath && existsSync(envPath)) {
    return {
      command: process.execPath,
      args: [envPath, "mcp"],
      source: "env",
      resolvedPath: envPath,
    };
  }

  // Prefer an already-cached rea-agents scripts/rea.mjs for fast local startup on Windows/macOS/Linux
  const candidates: string[] = [];
  const localAppData = process.env.LOCALAPPDATA;
  if (localAppData) {
    candidates.push(join(localAppData, "npm-cache", "_npx"));
  }
  candidates.push(join(homedir(), ".npm", "_npx"));

  for (const npxRoot of candidates) {
    if (!existsSync(npxRoot)) continue;
    try {
      for (const entry of readdirSync(npxRoot)) {
        const reaMjs = join(npxRoot, entry, "node_modules", "rea-agents", "scripts", "rea.mjs");
        if (existsSync(reaMjs)) {
          return {
            command: process.execPath,
            args: [reaMjs, "mcp"],
            source: "npx-cache",
            resolvedPath: reaMjs,
          };
        }
      }
    } catch {
      // Ignore unreadable cache dirs and fall back
    }
  }

  return {
    command: process.platform === "win32" ? "npx.cmd" : "npx",
    args: ["-y", "rea-agents@7.2.0", "mcp"],
    source: "global-npx",
    resolvedPath: null,
  };
}

export function loadConfig(): XRayConfig {
  const dataDir = resolve(process.env.XRAY_DATA_DIR?.trim() || join(APP_ROOT, "data"));
  const artifactsDir = join(dataDir, "artifacts");
  const evidenceDir = join(dataDir, "evidence");
  const dbPath = join(dataDir, "project-xray.sqlite");
  const webDistDir = join(APP_ROOT, "apps", "web", "dist");

  for (const dir of [dataDir, artifactsDir, evidenceDir]) {
    mkdirSync(dir, { recursive: true });
  }

  const rawProvider = (process.env.COPILOT_PROVIDER || "").trim().toLowerCase();
  const geminiApiKey = process.env.GEMINI_API_KEY?.trim() || null;
  const openaiApiKey = process.env.OPENAI_API_KEY?.trim() || null;

  let provider: XRayConfig["copilot"]["provider"] = "deterministic";
  if (rawProvider === "gemini" && geminiApiKey) {
    provider = "gemini";
  } else if (rawProvider === "openai-compat" && openaiApiKey) {
    provider = "openai-compat";
  } else if (!rawProvider && geminiApiKey) {
    provider = "gemini";
  } else if (!rawProvider && openaiApiKey) {
    provider = "openai-compat";
  }

  const maxUploadRaw = Number(process.env.MAX_UPLOAD_BYTES || 104_857_600);
  const maxUploadBytes = Number.isFinite(maxUploadRaw) && maxUploadRaw > 0 ? maxUploadRaw : 104_857_600;

  return {
    host: process.env.HOST?.trim() || "127.0.0.1",
    port: Number(process.env.PORT || 4174),
    dataDir,
    dbPath,
    artifactsDir,
    evidenceDir,
    webDistDir,
    maxUploadBytes,
    reaCommand: discoverReaEntrypoint(),
    copilot: {
      provider,
      geminiApiKey,
      geminiModel: process.env.GEMINI_MODEL?.trim() || "gemini-2.5-flash",
      openaiBaseUrl: (process.env.OPENAI_BASE_URL?.trim() || "https://api.openai.com/v1").replace(/\/+$/, ""),
      openaiApiKey,
      openaiModel: process.env.OPENAI_MODEL?.trim() || "gpt-4o-mini",
    },
  };
}

export function sanitizeFilename(name: string): string {
  const base = name.replace(/[/\\]/g, "_").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120);
  return base || "artifact.bin";
}
