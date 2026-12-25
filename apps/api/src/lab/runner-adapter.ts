import type {
  LabObservationBundle,
  LabResourceLimits,
  LabSessionRecord,
} from "./types.js";

export interface LabDispatchResult {
  remoteSessionId: string;
  status: "provisioning" | "running" | "completed";
  observations?: LabObservationBundle | null;
  message: string;
}

export interface LabDestroyResult {
  destroyed: boolean;
  receipt: string;
  message: string;
}

export class SandboxUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SandboxUnavailableError";
  }
}

export interface LabRunnerAdapter {
  readonly mode: "unavailable" | "remote-runner";
  startSession(session: LabSessionRecord): Promise<LabDispatchResult>;
  destroySession(session: LabSessionRecord): Promise<LabDestroyResult>;
}

/**
 * Default safe adapter used whenever no separate isolated emulator runner is configured.
 * Strictly refuses to execute anything on the normal application server.
 */
export class UnavailableLocalAdapter implements LabRunnerAdapter {
  readonly mode = "unavailable" as const;

  async startSession(_session: LabSessionRecord): Promise<LabDispatchResult> {
    throw new SandboxUnavailableError(
      "Dynamic execution is unavailable: no separate disposable Android emulator runner (XRAY_LAB_RUNNER_URL) is configured. Project X-Ray refuses to execute uploaded applications on the main application server."
    );
  }

  async destroySession(session: LabSessionRecord): Promise<LabDestroyResult> {
    return {
      destroyed: true,
      receipt: `local-noop-${session.id.slice(0, 8)}`,
      message: "No disposable emulator environment was provisioned on this host; marked cleaned up locally.",
    };
  }
}

/**
 * HTTP adapter connecting Project X-Ray to a separate, isolated X-RAY LAB runner VM/service.
 * Expects the runner to enforce VM isolation, virtual networking, resource caps, and wipe-on-destroy.
 */
export class RemoteIsolatedRunnerAdapter implements LabRunnerAdapter {
  readonly mode = "remote-runner" as const;
  private readonly baseUrl: string;
  private readonly token: string | null;

  constructor(baseUrl: string, token: string | null) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token?.trim() || null;
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (this.token) h.Authorization = `Bearer ${this.token}`;
    return h;
  }

  async startSession(session: LabSessionRecord): Promise<LabDispatchResult> {
    const limits: LabResourceLimits = {
      cpuCores: Math.min(4, Math.max(1, session.resourceLimits.cpuCores)),
      memoryMb: Math.min(4096, Math.max(512, session.resourceLimits.memoryMb)),
      diskMb: Math.min(8192, Math.max(512, session.resourceLimits.diskMb)),
      maxDurationSec: Math.min(300, Math.max(15, session.resourceLimits.maxDurationSec)),
    };

    const res = await fetch(`${this.baseUrl}/v1/sessions`, {
      method: "POST",
      headers: this.headers(),
      body: JSON.stringify({
        xraySessionId: session.id,
        targetSha256: session.targetSha256,
        targetName: session.targetName,
        isolationPolicy: session.isolationPolicy,
        resourceLimits: limits,
        authorization: {
          authorizedAt: session.authorization.authorizedAt,
          purposeNote: session.authorization.purposeNote,
        },
      }),
      signal: AbortSignal.timeout(20_000),
    });

    if (!res.ok) {
      throw new Error(`Remote isolated runner rejected session (HTTP ${res.status}).`);
    }

    const body = (await res.json()) as {
      remoteSessionId?: string;
      status?: "provisioning" | "running" | "completed";
      observations?: LabObservationBundle | null;
      message?: string;
    };

    if (!body.remoteSessionId) {
      throw new Error("Remote isolated runner response missing remoteSessionId.");
    }

    return {
      remoteSessionId: body.remoteSessionId,
      status: body.status ?? "provisioning",
      observations: body.observations ?? null,
      message: body.message ?? "Dispatched to separate disposable Android emulator runner.",
    };
  }

  async destroySession(session: LabSessionRecord): Promise<LabDestroyResult> {
    const targetId = session.remoteSessionId || session.id;
    const res = await fetch(`${this.baseUrl}/v1/sessions/${encodeURIComponent(targetId)}/destroy`, {
      method: "POST",
      headers: this.headers(),
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) {
      throw new Error(`Remote runner failed to destroy environment (HTTP ${res.status}).`);
    }
    const body = (await res.json()) as { destroyed?: boolean; receipt?: string; message?: string };
    return {
      destroyed: Boolean(body.destroyed ?? true),
      receipt: body.receipt ?? `remote-destroyed-${targetId.slice(0, 12)}`,
      message: body.message ?? "Disposable emulator environment destroyed and snapshot reset confirmed.",
    };
  }
}

export function getLabRunnerAdapter(): LabRunnerAdapter {
  const remoteUrl = process.env.XRAY_LAB_RUNNER_URL?.trim();
  if (!remoteUrl) {
    return new UnavailableLocalAdapter();
  }
  return new RemoteIsolatedRunnerAdapter(remoteUrl, process.env.XRAY_LAB_RUNNER_TOKEN?.trim() ?? null);
}
