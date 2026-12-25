import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { XRayConfig } from "./config.js";
import type { EngineStatusResponse, ProviderStatusItem, ToolAvailabilityGroup } from "./types.js";

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: NodeJS.Timeout;
  onProgress?: (pct: number, message: string) => void;
  progressToken?: string;
}

export interface ReaToolResult {
  raw: Record<string, unknown>;
  isError: boolean;
  untrustedContent: boolean;
  durationMs: number;
}

/**
 * Lightweight, zero-dependency JSON-RPC 2.0 MCP stdio client wrapping an unmodified
 * rea-agents server process. Serializes startup, tracks request deadlines, forwards
 * MCP progress notifications, and cleans up gracefully on shutdown.
 */
export class ReaAdapter {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private initialized = false;
  private starting: Promise<void> | null = null;
  private buffer = "";
  private nextId = 1;
  private pending = new Map<number, PendingRequest>();
  private progressHandlers = new Map<string, (pct: number, message: string) => void>();
  private lastStderr = "";
  private cachedStatus: EngineStatusResponse | null = null;
  private cachedStatusAt = 0;

  constructor(private readonly config: XRayConfig) {}

  private async ensureStarted(): Promise<void> {
    if (this.proc && this.initialized && !this.proc.killed && this.proc.exitCode === null) {
      return;
    }
    if (this.starting) {
      return this.starting;
    }
    this.starting = this.startProcess().finally(() => {
      this.starting = null;
    });
    return this.starting;
  }

  private async startProcess(): Promise<void> {
    await this.stop();
    const { command, args } = this.config.reaCommand;
    this.buffer = "";
    this.lastStderr = "";

    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: { ...process.env },
    });
    this.proc = child;

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      this.handleStdout(chunk);
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      this.lastStderr = (this.lastStderr + chunk).slice(-4000);
    });

    child.on("exit", (code, signal) => {
      const err = new Error(
        `REA MCP process exited (code=${code ?? "null"}, signal=${signal ?? "null"}). ${this.lastStderr.trim()}`.trim()
      );
      this.rejectAllPending(err);
      this.proc = null;
      this.initialized = false;
    });

    child.on("error", (err) => {
      this.rejectAllPending(err);
      this.proc = null;
      this.initialized = false;
    });

    // Perform MCP initialize handshake
    await this.sendRawRequest(
      "initialize",
      {
        protocolVersion: "2026-07-28",
        capabilities: {},
        clientInfo: {
          name: "project-xray",
          version: "1.0.0",
        },
      },
      30_000
    );

    this.sendNotification("notifications/initialized", {});
    this.initialized = true;
  }

  private handleStdout(chunk: string): void {
    this.buffer += chunk;
    let newlineIndex = this.buffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const line = this.buffer.slice(0, newlineIndex).trim();
      this.buffer = this.buffer.slice(newlineIndex + 1);
      if (line.length > 0) {
        this.processMessage(line);
      }
      newlineIndex = this.buffer.indexOf("\n");
    }
  }

  private processMessage(line: string): void {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(line) as Record<string, unknown>;
    } catch {
      return;
    }

    // Handle MCP progress notifications
    if (msg.method === "notifications/progress" && msg.params && typeof msg.params === "object") {
      const params = msg.params as Record<string, unknown>;
      const token = String(params.progressToken ?? "");
      const handler = this.progressHandlers.get(token);
      if (handler) {
        const progress = Number(params.progress ?? 0);
        const total = Number(params.total ?? 100);
        const pct = total > 0 ? Math.min(99, Math.max(1, Math.round((progress / total) * 100))) : 50;
        handler(pct, String(params.message ?? "Analyzing..."));
      }
      return;
    }

    if (typeof msg.id === "number") {
      const pending = this.pending.get(msg.id);
      if (!pending) return;
      this.pending.delete(msg.id);
      clearTimeout(pending.timer);
      if (pending.progressToken) {
        this.progressHandlers.delete(pending.progressToken);
      }

      if (msg.error && typeof msg.error === "object") {
        const rpcErr = msg.error as Record<string, unknown>;
        pending.reject(new Error(`REA RPC error (${String(rpcErr.code ?? "?")}): ${String(rpcErr.message ?? "Unknown error")}`));
      } else {
        pending.resolve(msg.result);
      }
    }
  }

  private sendNotification(method: string, params: Record<string, unknown>): void {
    if (!this.proc || !this.proc.stdin.writable) return;
    const payload = JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n";
    this.proc.stdin.write(payload);
  }

  private sendRawRequest(
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
    onProgress?: (pct: number, message: string) => void
  ): Promise<unknown> {
    if (!this.proc || !this.proc.stdin.writable) {
      return Promise.reject(new Error("REA MCP process is not running."));
    }
    const id = this.nextId++;
    const progressToken = onProgress ? `xray-${id}` : undefined;
    const enrichedParams = progressToken
      ? { ...params, _meta: { ...(params._meta as Record<string, unknown> | undefined), progressToken } }
      : params;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        if (progressToken) this.progressHandlers.delete(progressToken);
        reject(new Error(`REA tool request '${method}' timed out after ${Math.round(timeoutMs / 1000)}s.`));
      }, timeoutMs);

      if (progressToken && onProgress) {
        this.progressHandlers.set(progressToken, onProgress);
      }
      this.pending.set(id, { resolve, reject, timer, onProgress, progressToken });

      const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params: enrichedParams }) + "\n";
      this.proc!.stdin.write(payload, (err) => {
        if (err) {
          this.pending.delete(id);
          if (progressToken) this.progressHandlers.delete(progressToken);
          clearTimeout(timer);
          reject(err);
        }
      });
    });
  }

  private rejectAllPending(error: Error): void {
    for (const [id, p] of this.pending.entries()) {
      clearTimeout(p.timer);
      if (p.progressToken) this.progressHandlers.delete(p.progressToken);
      p.reject(error);
      this.pending.delete(id);
    }
  }

  async callTool(
    name: string,
    args: Record<string, unknown>,
    options?: { timeoutMs?: number; onProgress?: (pct: number, message: string) => void }
  ): Promise<ReaToolResult> {
    await this.ensureStarted();
    const started = Date.now();
    const timeoutMs = options?.timeoutMs ?? 180_000;

    const result = (await this.sendRawRequest(
      "tools/call",
      { name, arguments: args },
      timeoutMs,
      options?.onProgress
    )) as Record<string, unknown>;

    const durationMs = Date.now() - started;
    const isError = result?.isError === true;
    const meta = result?._meta as Record<string, unknown> | undefined;
    const provenance = meta?.provenance as Record<string, unknown> | undefined;
    const untrustedContent = provenance?.untrusted_content === true || name !== "binary_session";

    // Prefer structuredContent when available, else parse text content JSON
    let parsed: Record<string, unknown> = {};
    if (result?.structuredContent && typeof result.structuredContent === "object") {
      parsed = result.structuredContent as Record<string, unknown>;
    } else if (Array.isArray(result?.content)) {
      const textItem = result.content.find(
        (item): item is { type: string; text: string } =>
          typeof item === "object" && item !== null && (item as { type?: string }).type === "text" && typeof (item as { text?: string }).text === "string"
      );
      if (textItem) {
        try {
          parsed = JSON.parse(textItem.text) as Record<string, unknown>;
        } catch {
          parsed = { text: textItem.text };
        }
      }
    }

    return {
      raw: parsed,
      isError,
      untrustedContent,
      durationMs,
    };
  }

  async getEngineStatus(force = false): Promise<EngineStatusResponse> {
    if (!force && this.cachedStatus && Date.now() - this.cachedStatusAt < 30_000) {
      return this.cachedStatus;
    }

    const base: EngineStatusResponse = {
      connected: false,
      checkedAt: new Date().toISOString(),
      reaSource: this.config.reaCommand.source,
      reaPath: this.config.reaCommand.resolvedPath,
      serverName: null,
      serverVersion: null,
      protocolVersion: null,
      platform: process.platform,
      nodeVersion: process.version,
      catalogCounts: null,
      toolTotals: {
        total: 0,
        availableNow: 0,
        targetRequired: 0,
        providerUnavailable: 0,
        providerMissing: 0,
        unsupportedHost: 0,
      },
      providers: [],
      groups: [],
      copilot: {
        provider: this.config.copilot.provider,
        model:
          this.config.copilot.provider === "gemini"
            ? this.config.copilot.geminiModel
            : this.config.copilot.provider === "openai-compat"
              ? this.config.copilot.openaiModel
              : null,
      },
      error: null,
    };

    try {
      const res = await this.callTool("binary_session", { detail: "complete" }, { timeoutMs: 45_000 });
      const payload = (res.raw.result && typeof res.raw.result === "object"
        ? res.raw.result
        : res.raw) as Record<string, unknown>;

      const identity = (payload.server_identity ?? {}) as Record<string, unknown>;
      const serverInfo = (identity.server ?? {}) as Record<string, unknown>;
      const catalog = (identity.catalog ?? {}) as Record<string, unknown>;
      const counts = (catalog.counts ?? {}) as Record<string, unknown>;

      const rawGroups = Array.isArray((payload.tool_availability as Record<string, unknown> | undefined)?.groups)
        ? ((payload.tool_availability as Record<string, unknown>).groups as Array<Record<string, unknown>>)
        : [];

      const groups: ToolAvailabilityGroup[] = rawGroups.map((g) => {
        const names = Array.isArray(g.names) ? g.names.map(String) : [];
        return {
          available: Boolean(g.available),
          reason: String(g.reason ?? "unknown"),
          count: names.length,
          sampleNames: names.slice(0, 6),
          names,
        };
      });

      const totals = { ...base.toolTotals };
      for (const g of groups) {
        totals.total += g.count;
        if (g.available) totals.availableNow += g.count;
        else if (g.reason === "target_required") totals.targetRequired += g.count;
        else if (g.reason === "provider_unavailable") totals.providerUnavailable += g.count;
        else if (g.reason === "provider_missing") totals.providerMissing += g.count;
        else if (g.reason === "unsupported_host") totals.unsupportedHost += g.count;
      }

      const rawCandidates = Array.isArray(payload.analysis_provider_candidates)
        ? (payload.analysis_provider_candidates as Array<Record<string, unknown>>)
        : [];
      const providers: ProviderStatusItem[] = rawCandidates.map((c) => {
        const p = (c.provider ?? {}) as Record<string, unknown>;
        const a = (c.availability ?? {}) as Record<string, unknown>;
        return {
          id: String(p.id ?? "unknown"),
          name: String(p.name ?? "Unknown"),
          version: p.version ? String(p.version) : null,
          status: String(a.status ?? "unknown"),
          code: a.code ? String(a.code) : null,
          reason: String(a.reason ?? ""),
          remediation: a.remediation ? String(a.remediation) : null,
        };
      });

      const status: EngineStatusResponse = {
        ...base,
        connected: !res.isError,
        serverName: serverInfo.name ? String(serverInfo.name) : "rea",
        serverVersion: serverInfo.version ? String(serverInfo.version) : null,
        protocolVersion: identity.negotiated_protocol_version
          ? String(identity.negotiated_protocol_version)
          : null,
        catalogCounts: {
          cliCommands: Number(counts.cli_commands ?? 0),
          mcpTools: Number(counts.mcp_tools ?? totals.total),
          mcpPrompts: Number(counts.mcp_prompts ?? 0),
        },
        toolTotals: totals,
        providers,
        groups,
      };
      this.cachedStatus = status;
      this.cachedStatusAt = Date.now();
      return status;
    } catch (err) {
      return {
        ...base,
        connected: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async stop(): Promise<void> {
    if (!this.proc) return;
    const child = this.proc;
    this.proc = null;
    this.initialized = false;
    this.rejectAllPending(new Error("REA MCP adapter stopped."));
    try {
      child.stdin.end();
    } catch {
      // Ignore
    }
    try {
      child.kill();
    } catch {
      // Ignore
    }
  }
}
