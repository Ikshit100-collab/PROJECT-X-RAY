import { createHash, randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import { closeSync, existsSync, openSync, readSync, statSync } from "node:fs";
import { extname } from "node:path";
import type { ReaAdapter } from "./rea-adapter.js";
import type { XRayStore } from "./store.js";
import type {
  ArtifactKind,
  ArtifactRecord,
  FindingSeverity,
  JobRecord,
  ScanPlanItem,
} from "./types.js";

export function computeFileSha256(filePath: string): string {
  const hash = createHash("sha256");
  const fd = openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    let bytesRead = 0;
    while ((bytesRead = readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
    }
    return hash.digest("hex");
  } finally {
    closeSync(fd);
  }
}

export function detectArtifactKind(localPath: string, originalName: string): { kind: ArtifactKind; isDirectory: boolean } {
  const stats = statSync(localPath);
  if (stats.isDirectory()) {
    // Check for package.json or electron hints? Still safely classify as directory/javascript
    return { kind: "javascript", isDirectory: true };
  }

  const ext = extname(originalName || localPath).toLowerCase();
  if (ext === ".asar") return { kind: "electron", isDirectory: false };
  if (ext === ".apk" || ext === ".aab" || ext === ".ipa") return { kind: "apk", isDirectory: false };
  if (ext === ".har" || ext === ".saz" || ext === ".qlog") return { kind: "har", isDirectory: false };
  if (ext === ".wasm") return { kind: "wasm", isDirectory: false };
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs" || ext === ".ts" || ext === ".jsx" || ext === ".tsx" || ext === ".json" || ext === ".html") {
    return { kind: "javascript", isDirectory: false };
  }
  if (ext === ".zip" || ext === ".jar" || ext === ".nupkg" || ext === ".vsix" || ext === ".whl" || ext === ".deb") {
    return { kind: "archive", isDirectory: false };
  }
  if (ext === ".dll" || ext === ".exe" || ext === ".sys") {
    return { kind: "pe", isDirectory: false };
  }

  // Inspect leading magic bytes
  const fd = openSync(localPath, "r");
  try {
    const head = Buffer.alloc(16);
    const n = readSync(fd, head, 0, 16, 0);
    if (n >= 2 && head[0] === 0x4d && head[1] === 0x5a) {
      return { kind: "pe", isDirectory: false };
    }
    if (n >= 4 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
      return { kind: "elf", isDirectory: false };
    }
    if (n >= 4 && head[0] === 0x00 && head[1] === 0x61 && head[2] === 0x73 && head[3] === 0x6d) {
      return { kind: "wasm", isDirectory: false };
    }
    if (n >= 4 && head[0] === 0x50 && head[1] === 0x4b && head[2] === 0x03 && head[3] === 0x04) {
      return { kind: "archive", isDirectory: false };
    }
  } finally {
    closeSync(fd);
  }

  return { kind: "file", isDirectory: false };
}

export function buildScanPlan(artifact: ArtifactRecord): ScanPlanItem[] {
  const path = artifact.localPath;

  switch (artifact.detectedKind) {
    case "electron":
      return [
        {
          toolName: "analyze_javascript_application",
          label: "JavaScript / Electron Graph",
          reason: "Static AST, IPC channel, preload, and route analysis (summary mode)",
          args: { input_path: path, detail: "summary" },
        },
        {
          toolName: "audit_release_exposure",
          label: "Release Exposure Audit",
          reason: "Checks for exposed debug artifacts, source maps, and credential markers",
          args: { path },
        },
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Measures randomness across blocks to spot packed or encrypted regions",
          args: { path },
        },
      ];

    case "javascript":
      if (artifact.isDirectory) {
        return [
          {
            toolName: "analyze_javascript_application",
            label: "JavaScript Application Graph",
            reason: "Static AST, semantic object-flow, promise, timer, and route analysis",
            args: { input_path: path, detail: "summary" },
          },
          {
            toolName: "audit_release_exposure",
            label: "Release Exposure Audit",
            reason: "Checks for exposed debug companions, secrets patterns, and config exposure",
            args: { path },
          },
        ];
      }
      return [
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Checks whether the script is readable source or obfuscated/packed bytes",
          args: { path },
        },
        {
          toolName: "inspect_file_strings",
          label: "Printable Strings",
          reason: "Extracts UTF-8 and UTF-16LE strings with exact file offsets",
          args: { path, min_length: 6 },
        },
        {
          toolName: "audit_release_exposure",
          label: "Release Exposure Audit",
          reason: "Checks sibling debug companions and static exposure rules",
          args: { path },
        },
      ];

    case "apk":
      return [
        {
          toolName: "inspect_apk_signature",
          label: "APK Signature & Signers",
          reason: "Inspects v1/v2/v3/v3.1 signers, certificate SHA-256 digests, and SDK ranges",
          args: { path, detail: "summary" },
        },
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Identifies compressed/encrypted payloads inside the package",
          args: { path },
        },
        {
          toolName: "inspect_file_strings",
          label: "Printable Strings",
          reason: "Scans printable strings with exact file offsets",
          args: { path, min_length: 8 },
        },
      ];

    case "pe":
    case "dotnet":
      return [
        {
          toolName: "inspect_binary_hardening",
          label: "Binary Hardening",
          reason: "Checks ASLR/PIE, NX/DEP, CFG, stack protector, and stripped flags",
          args: { path },
        },
        {
          toolName: "inspect_pe_imports",
          label: "PE Imports & Imphash",
          reason: "Extracts DLL and API import table with import hash",
          args: { path, detail: "summary" },
        },
        {
          toolName: "identify_native_toolchain",
          label: "Toolchain Fingerprinting",
          reason: "Checks markers for Nim, Zig, GHC, OCaml, D, or Fortran compilers",
          args: { path },
        },
        {
          toolName: "audit_release_exposure",
          label: "Release Exposure Audit",
          reason: "Checks shipped artifact exposure rules and debug companions",
          args: { path },
        },
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Spots packed/encrypted sections or high-entropy overlays",
          args: { path },
        },
        {
          toolName: "inspect_file_strings",
          label: "Printable Strings",
          reason: "Extracts UTF-8 and UTF-16LE strings with exact offsets",
          args: { path, min_length: 6 },
        },
      ];

    case "elf":
      return [
        {
          toolName: "inspect_binary_hardening",
          label: "Binary Hardening",
          reason: "Checks PIE, NX, RELRO, stack canary, FORTIFY, and stripped flags",
          args: { path },
        },
        {
          toolName: "identify_native_toolchain",
          label: "Toolchain Fingerprinting",
          reason: "Checks compiler/runtime markers in data and code sections",
          args: { path },
        },
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Spots packed/encrypted sections",
          args: { path },
        },
        {
          toolName: "inspect_file_strings",
          label: "Printable Strings",
          reason: "Extracts printable strings with exact offsets",
          args: { path, min_length: 6 },
        },
      ];

    case "har":
      return [
        {
          toolName: "inspect_web_network_capture",
          label: "Network Capture Inspection",
          reason: "Parses recorded HTTP requests, responses, and headers offline",
          args: { path },
        },
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Checks capture file entropy",
          args: { path },
        },
      ];

    default:
      return [
        {
          toolName: "inspect_byte_entropy",
          label: "Entropy Profile",
          reason: "Measures randomness across 4 KiB blocks and detects high/low runs",
          args: { path },
        },
        {
          toolName: "inspect_file_strings",
          label: "Printable Strings",
          reason: "Extracts readable UTF-8 and UTF-16LE strings with file offsets",
          args: { path, min_length: 6 },
        },
      ];
  }
}

export class JobRunner extends EventEmitter {
  private queue: string[] = [];
  private processing = false;

  constructor(
    private readonly store: XRayStore,
    private readonly rea: ReaAdapter
  ) {
    super();
  }

  enqueueScanPlan(artifact: ArtifactRecord, customPlan?: ScanPlanItem[]): JobRecord[] {
    const plan = customPlan ?? buildScanPlan(artifact);
    const created: JobRecord[] = [];
    for (const item of plan) {
      const job = this.store.createJob({
        projectId: artifact.projectId,
        artifactId: artifact.id,
        toolName: item.toolName,
        args: item.args,
      });
      created.push(job);
      this.queue.push(job.id);
      this.emitEvent("job", job);
    }

    // Add honest unknown note when external APK/native providers aren't installed
    if (artifact.detectedKind === "apk") {
      const u = this.store.addUnknown({
        projectId: artifact.projectId,
        evidenceId: null,
        description: "DEX/Java source decompilation and Android XML resource decoding were not executed.",
        reason: "Requires optional Java + pinned jadx-headless-mcp JAR (REA_JADX_MCP_JAR) and APKTool.",
      });
      this.emitEvent("unknown", u);
    } else if (artifact.detectedKind === "pe" || artifact.detectedKind === "elf") {
      const u = this.store.addUnknown({
        projectId: artifact.projectId,
        evidenceId: null,
        description: "Full function-level pseudocode decompilation and call-graph recovery were not executed.",
        reason: "Requires optional Ghidra 12.2+ with JDK 25+ (GHIDRA_INSTALL_DIR) or an IDA MCP configuration.",
      });
      this.emitEvent("unknown", u);
    }

    void this.drain();
    return created;
  }

  enqueueSingleTool(projectId: string, artifact: ArtifactRecord, toolName: string, args: Record<string, unknown>): JobRecord {
    const job = this.store.createJob({
      projectId,
      artifactId: artifact.id,
      toolName,
      args,
    });
    this.queue.push(job.id);
    this.emitEvent("job", job);
    void this.drain();
    return job;
  }

  private emitEvent(type: string, data: unknown): void {
    this.emit("event", { type, data, timestamp: new Date().toISOString() });
  }

  private async drain(): Promise<void> {
    if (this.processing) return;
    this.processing = true;

    try {
      while (this.queue.length > 0) {
        const jobId = this.queue.shift()!;
        await this.executeJob(jobId);
      }
    } finally {
      this.processing = false;
    }
  }

  private async executeJob(jobId: string): Promise<void> {
    const job = this.store.getJob(jobId);
    if (!job || job.status === "cancelled") return;

    const artifact = this.store.getArtifact(job.artifactId);
    if (!artifact || !existsSync(artifact.localPath)) {
      const failed = this.store.updateJob(jobId, {
        status: "failed",
        stage: "failed",
        errorText: "Artifact path no longer exists on disk.",
        finishedAt: new Date().toISOString(),
      });
      if (failed) this.emitEvent("job", failed);
      return;
    }

    const startedAt = new Date().toISOString();
    const running = this.store.updateJob(jobId, {
      status: "running",
      progressPct: 10,
      stage: `Running ${job.toolName}...`,
      startedAt,
    });
    if (running) this.emitEvent("job", running);

    try {
      const res = await this.rea.callTool(job.toolName, job.args, {
        timeoutMs: 240_000,
        onProgress: (pct, msg) => {
          const updated = this.store.updateJob(jobId, {
            progressPct: Math.max(12, Math.min(95, pct)),
            stage: msg || `Running ${job.toolName}...`,
          });
          if (updated) this.emitEvent("job", updated);
        },
      });

      if (res.isError) {
        const errText = extractErrorText(res.raw);
        const failed = this.store.updateJob(jobId, {
          status: "failed",
          progressPct: 100,
          stage: "failed",
          errorText: errText,
          durationMs: res.durationMs,
          finishedAt: new Date().toISOString(),
        });
        if (failed) this.emitEvent("job", failed);
        return;
      }

      // Some REA tools wrap oversized results (>32 KiB) in { summary: { evidence_id, normalized_result: { summary: {...} } } }
      const rawObj = res.raw;
      const wrappedSummary =
        rawObj.summary &&
        typeof rawObj.summary === "object" &&
        typeof (rawObj.summary as Record<string, unknown>).evidence_id === "string"
          ? (rawObj.summary as Record<string, unknown>)
          : null;
      const envelope = wrappedSummary ?? rawObj;

      const evidenceId =
        typeof envelope.evidence_id === "string" && envelope.evidence_id.length > 0
          ? envelope.evidence_id
          : `ev_xray_${randomUUID().replace(/-/g, "")}`;

      const providerObj = (envelope.provider ?? {}) as Record<string, unknown>;
      const subjectObj = (envelope.subject ?? {}) as Record<string, unknown>;
      const identityObj = (subjectObj.identity ?? {}) as Record<string, unknown>;
      const normalizedTop = (envelope.normalized_result ?? envelope.result ?? envelope) as Record<string, unknown>;
      // Unwrap one extra summary level when REA returned an inspect_analysis_view summary envelope
      const normalized =
        wrappedSummary &&
        normalizedTop.summary &&
        typeof normalizedTop.summary === "object" &&
        !Array.isArray(normalizedTop.summary)
          ? (normalizedTop.summary as Record<string, unknown>)
          : normalizedTop;
      const limitations = Array.isArray(envelope.limitations)
        ? envelope.limitations.map(String)
        : Array.isArray(normalizedTop.limitations)
          ? normalizedTop.limitations.map(String)
          : Array.isArray(normalized.limitations)
            ? normalized.limitations.map(String)
            : [];

      const compactSummary = buildCompactSummary(job.toolName, normalized);

      const savedEvidence = this.store.saveEvidence({
        evidenceId,
        projectId: job.projectId,
        artifactId: job.artifactId,
        jobId: job.id,
        operation: wrappedSummary ? job.toolName : String(envelope.operation ?? job.toolName),
        providerId: providerObj.id ? String(providerObj.id) : null,
        providerName: providerObj.name ? String(providerObj.name) : null,
        confidence: envelope.confidence ? String(envelope.confidence) : "observed",
        authority: envelope.authority ? String(envelope.authority) : null,
        subjectSha256: identityObj.sha256 ? String(identityObj.sha256) : artifact.sha256,
        summary: compactSummary,
        limitations,
        untrusted: res.untrustedContent,
        fullPayload: res.raw,
      });
      this.emitEvent("evidence", savedEvidence);

      // Extract real findings & unknowns from tool output
      this.extractFindingsAndUnknowns(job.projectId, evidenceId, job.toolName, normalized);

      const completed = this.store.updateJob(jobId, {
        status: "completed",
        progressPct: 100,
        stage: "completed",
        evidenceId,
        durationMs: res.durationMs,
        finishedAt: new Date().toISOString(),
      });
      if (completed) this.emitEvent("job", completed);
    } catch (err) {
      const failed = this.store.updateJob(jobId, {
        status: "failed",
        progressPct: 100,
        stage: "failed",
        errorText: err instanceof Error ? err.message : String(err),
        finishedAt: new Date().toISOString(),
      });
      if (failed) this.emitEvent("job", failed);
    }
  }

  private extractFindingsAndUnknowns(
    projectId: string,
    evidenceId: string,
    toolName: string,
    normalized: Record<string, unknown>
  ): void {
    // 1. Byte entropy high-entropy runs
    if (toolName === "inspect_byte_entropy") {
      const runs = Array.isArray(normalized.runs) ? (normalized.runs as Array<Record<string, unknown>>) : [];
      for (const run of runs.slice(0, 10)) {
        const kind = String(run.kind ?? run.classification ?? "");
        if (kind === "high" || Number(run.entropy ?? 0) >= 7.2) {
          const f = this.store.addFinding({
            projectId,
            evidenceId,
            ruleId: "entropy.high-region",
            title: "High-entropy byte region detected",
            severity: "info",
            status: "observed",
            observation: `Offset ${String(run.offset ?? 0)} (${String(run.length ?? 0)} bytes) has high entropy (>= 7.2). Could indicate compression, media assets, packing, or encryption.`,
            remediation: "Inspect the region manually or verify whether packed/compressed assets are expected.",
            location: `offset:${String(run.offset ?? 0)}`,
          });
          this.emitEvent("finding", f);
        }
      }
    }

    // 2. Release exposure audit checks
    if (toolName === "audit_release_exposure") {
      const checks = Array.isArray(normalized.checks)
        ? (normalized.checks as Array<Record<string, unknown>>)
        : [];
      for (const chk of checks) {
        const status = String(chk.status ?? "unknown").toLowerCase();
        const ruleId = String(chk.id ?? "exposure.check");
        const obs = String(chk.observation ?? chk.summary ?? chk.reason ?? "See linked evidence record.");
        const remediation = String(chk.remediation ?? "");

        if (status === "fail" || status === "exposed" || status === "finding" || status === "warn") {
          const sev: FindingSeverity =
            String(chk.severity ?? "").toLowerCase() === "critical"
              ? "critical"
              : String(chk.severity ?? "").toLowerCase() === "high" || status === "exposed"
                ? "high"
                : status === "fail"
                  ? "medium"
                  : "low";
          const f = this.store.addFinding({
            projectId,
            evidenceId,
            ruleId,
            title: String(chk.title ?? ruleId),
            severity: sev,
            status,
            observation: obs.slice(0, 600),
            remediation: remediation.slice(0, 400),
            location: String(chk.location ?? ""),
          });
          this.emitEvent("finding", f);
        } else if (status === "unknown" || status === "unassessed") {
          const u = this.store.addUnknown({
            projectId,
            evidenceId,
            description: `Exposure check '${ruleId}' could not be conclusively assessed.`,
            reason: obs.slice(0, 300),
          });
          this.emitEvent("unknown", u);
        }
      }
    }

    // 3. Binary hardening missing protections
    if (toolName === "inspect_binary_hardening") {
      const hardening = (normalized.hardening ?? normalized.protections ?? normalized) as Record<string, unknown>;
      for (const [key, val] of Object.entries(hardening)) {
        if (val && typeof val === "object" && !Array.isArray(val)) {
          const entry = val as Record<string, unknown>;
          const state = String(entry.status ?? entry.state ?? "").toLowerCase();
          if (state === "disabled" || state === "missing" || state === "absent" || state === "none") {
            const f = this.store.addFinding({
              projectId,
              evidenceId,
              ruleId: `hardening.${key}`,
              title: `Binary hardening not enabled: ${key}`,
              severity: "medium",
              status: state,
              observation: String(entry.detail ?? entry.reason ?? `${key} reported as ${state}.`),
              remediation: `Review compiler/linker flags to enable ${key} if supported by your target platform.`,
              location: key,
            });
            this.emitEvent("finding", f);
          }
        }
      }
    }

    // 4. JavaScript summary unknowns
    if (toolName === "analyze_javascript_application") {
      const summary = (normalized.summary ?? normalized) as Record<string, unknown>;
      const cov = (summary.coverage ?? {}) as Record<string, unknown>;
      const appUnknowns = Number(cov.application_unknowns ?? 0);
      const semUnknowns = Number(cov.semantic_unknowns ?? 0);
      if (appUnknowns > 0 || semUnknowns > 0) {
        const u = this.store.addUnknown({
          projectId,
          evidenceId,
          description: `Static JS analysis reported ${appUnknowns} application unknowns and ${semUnknowns} semantic unknowns.`,
          reason: "Dynamic expressions, external globals, or unselected files cannot be fully resolved statically.",
        });
        this.emitEvent("unknown", u);
      }
    }
  }
}

function buildCompactSummary(toolName: string, normalized: Record<string, unknown>): Record<string, unknown> {
  if (toolName === "inspect_byte_entropy") {
    return {
      file_entropy: normalized.file_entropy ?? null,
      block_size: normalized.block_size ?? 4096,
      bytes: (normalized.artifact as Record<string, unknown> | undefined)?.bytes ?? null,
      blocks: Array.isArray(normalized.blocks) ? normalized.blocks.slice(0, 64) : [],
      runs_count: Array.isArray(normalized.runs) ? normalized.runs.length : 0,
      runs: Array.isArray(normalized.runs) ? normalized.runs.slice(0, 16) : [],
    };
  }
  if (toolName === "inspect_file_strings") {
    const strings = Array.isArray(normalized.strings) ? normalized.strings : [];
    return {
      encoding_counts: normalized.encoding_counts ?? [],
      total_returned: Number(normalized.string_count ?? strings.length),
      sample_strings: strings.slice(0, 64),
    };
  }
  if (toolName === "analyze_javascript_application") {
    return {
      parent_evidence_id: normalized.parent_evidence_id ?? null,
      summary: normalized.summary ?? normalized,
    };
  }
  if (toolName === "audit_release_exposure") {
    const checks = Array.isArray(normalized.checks) ? (normalized.checks as Array<Record<string, unknown>>) : [];
    const counts: Record<string, number> = {};
    for (const c of checks) {
      const s = String(c.status ?? "unknown");
      counts[s] = (counts[s] ?? 0) + 1;
    }
    return {
      check_count: checks.length,
      status_counts: counts,
      coverage: normalized.coverage ?? null,
    };
  }
  // Keep top-level compact snapshot for other tools
  const text = JSON.stringify(normalized);
  if (text.length <= 12_000) return normalized;
  return { truncated: true, keys: Object.keys(normalized).slice(0, 40) };
}

function extractErrorText(raw: Record<string, unknown>): string {
  if (typeof raw.message === "string") return raw.message;
  if (typeof raw.error === "string") return raw.error;
  if (raw.error && typeof raw.error === "object") {
    const e = raw.error as Record<string, unknown>;
    if (typeof e.message === "string") return e.message;
  }
  if (typeof raw.text === "string") return raw.text.slice(0, 500);
  return "REA tool reported an error (see logs for details).";
}
