import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { LabInfrastructureStatus, LabToolProbe } from "./types.js";

function findBinary(bin: string): string | null {
  try {
    const cmd = process.platform === "win32" ? "where.exe" : "which";
    const out = execFileSync(cmd, [bin], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000,
    }).trim();
    const first = out.split(/\r?\n/)[0]?.trim();
    return first || null;
  } catch {
    return null;
  }
}

function maskUrl(raw: string): string {
  try {
    const u = new URL(raw);
    return `${u.protocol}//${u.host}${u.pathname === "/" ? "" : u.pathname}`;
  } catch {
    return "(invalid URL)";
  }
}

export async function probeLabInfrastructure(): Promise<LabInfrastructureStatus> {
  const androidSdkEnv = process.env.ANDROID_SDK_ROOT?.trim() || process.env.ANDROID_HOME?.trim() || "";
  const defaultWinSdk = process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, "Android", "Sdk") : "";
  const sdkPath = androidSdkEnv && existsSync(androidSdkEnv)
    ? androidSdkEnv
    : defaultWinSdk && existsSync(defaultWinSdk)
    ? defaultWinSdk
    : null;

  const adbPath = findBinary("adb");
  const emulatorPath = findBinary("emulator");
  const avdManagerPath = findBinary("avdmanager");
  const qemuPath = findBinary("qemu-system-x86_64");
  const dockerPath = findBinary("docker");
  const podmanPath = findBinary("podman");
  const wslPath = findBinary("wsl");

  const hostTools: LabToolProbe[] = [
    {
      id: "android-sdk",
      label: "Android SDK (ANDROID_SDK_ROOT)",
      required: true,
      found: Boolean(sdkPath),
      path: sdkPath,
      notes: sdkPath ? "SDK directory detected." : "Required inside an isolated sandbox VM, not recommended on the web server host.",
    },
    {
      id: "adb",
      label: "Android Debug Bridge (adb)",
      required: true,
      found: Boolean(adbPath),
      path: adbPath,
      notes: "Used only by the isolated runner to collect logs and tear down disposable AVDs.",
    },
    {
      id: "emulator",
      label: "Android Emulator Binary",
      required: true,
      found: Boolean(emulatorPath),
      path: emulatorPath,
      notes: "Runs disposable read-only system images with -wipe-data / snapshot rollback.",
    },
    {
      id: "avdmanager",
      label: "AVD Manager",
      required: true,
      found: Boolean(avdManagerPath),
      path: avdManagerPath,
      notes: "Provisions ephemeral Android Virtual Devices.",
    },
    {
      id: "qemu",
      label: "QEMU / Hardware Hypervisor",
      required: true,
      found: Boolean(qemuPath),
      path: qemuPath,
      notes: "Hardware virtualization backend for VM-level isolation.",
    },
    {
      id: "docker",
      label: "Docker Engine",
      required: false,
      found: Boolean(dockerPath),
      path: dockerPath,
      notes: "Optional container boundary for network sinkhole/proxy & runner orchestration.",
    },
    {
      id: "podman",
      label: "Podman",
      required: false,
      found: Boolean(podmanPath),
      path: podmanPath,
      notes: "Optional rootless container runtime alternative to Docker.",
    },
    {
      id: "wsl",
      label: "WSL2",
      required: false,
      found: Boolean(wslPath),
      path: wslPath,
      notes: wslPath ? "Binary present; does NOT provide an Android emulator or network sandbox by itself." : "Not present.",
    },
  ];

  const remoteUrl = process.env.XRAY_LAB_RUNNER_URL?.trim() || "";
  const remoteToken = process.env.XRAY_LAB_RUNNER_TOKEN?.trim() || "";
  let remoteReachable: boolean | null = null;
  let remoteMessage = "No remote isolated sandbox runner configured (set XRAY_LAB_RUNNER_URL to connect a separate VM/emulator worker).";

  if (remoteUrl) {
    try {
      const headers: Record<string, string> = {};
      if (remoteToken) headers.Authorization = `Bearer ${remoteToken}`;
      const res = await fetch(`${remoteUrl.replace(/\/+$/, "")}/v1/health`, {
        headers,
        signal: AbortSignal.timeout(4000),
      });
      remoteReachable = res.ok;
      remoteMessage = res.ok
        ? "External isolated runner responded healthy."
        : `External runner returned HTTP ${res.status}.`;
    } catch (err) {
      remoteReachable = false;
      remoteMessage = `External runner unreachable: ${err instanceof Error ? err.message : "connection failed"}`;
    }
  }

  const missingRequirements: string[] = [];
  if (!remoteUrl) {
    missingRequirements.push("Remote isolated runner endpoint (XRAY_LAB_RUNNER_URL) is not configured.");
    for (const t of hostTools) {
      if (t.required && !t.found) missingRequirements.push(`${t.label} is not installed.`);
    }
    missingRequirements.push("Dedicated isolated virtual network (airgapped / DNS sinkhole / monitored proxy) separating the emulator from LAN & host.");
    missingRequirements.push("Disposable snapshot lifecycle controller verifying destruction after every session.");
  } else if (remoteReachable === false) {
    missingRequirements.push(`Configured XRAY_LAB_RUNNER_URL is currently unreachable (${remoteMessage}).`);
  }

  const readyForDynamicExecution = Boolean(remoteUrl && remoteReachable === true);

  return {
    mode: remoteUrl ? "remote-configured" : "unavailable",
    readyForDynamicExecution,
    hostExecutionAllowed: false,
    checkedAt: new Date().toISOString(),
    platform: `${process.platform}-${process.arch}`,
    remoteRunner: {
      configured: Boolean(remoteUrl),
      urlMasked: remoteUrl ? maskUrl(remoteUrl) : null,
      tokenConfigured: Boolean(remoteToken),
      reachable: remoteReachable,
      message: remoteMessage,
    },
    hostTools,
    missingRequirements,
    recommendedNextSteps: [
      "Keep dynamic execution OFF the main Project X-Ray web server (enforced by design).",
      "Provision a separate disposable VM/host with Android Emulator (AVD + KVM/Hyper-V), DNS sinkhole, and non-routable virtual network.",
      "Deploy the X-RAY LAB runner service implementing /v1/health, /v1/sessions, /v1/sessions/:id, and /v1/sessions/:id/destroy (see XRAY_LAB_INFRASTRUCTURE.md).",
      "Set XRAY_LAB_RUNNER_URL and XRAY_LAB_RUNNER_TOKEN in .env and restart the API.",
      "Alternatively, import real JSON observation bundles captured in your own offline disposable emulator using the Import Observations panel.",
    ],
    policyNotice:
      "Authorized defensive research only. X-RAY LAB never executes uploaded applications on the application server and contains no stealth, anti-analysis evasion, persistence, credential-theft, or exploitation features.",
  };
}
