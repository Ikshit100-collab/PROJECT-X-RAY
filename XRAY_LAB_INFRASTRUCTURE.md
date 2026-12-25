# X-RAY LAB — Controlled Dynamic-Analysis Infrastructure Guide

> **Safety Principle:** PROJECT X-RAY **never executes uploaded APKs or binaries on the normal application server.** Dynamic execution is disabled by default and is only enabled when connected to a separate, disposable, network-isolated emulator runner.

## Current Host Status (Honest Audit)

On this Windows verification host, live probing (`GET /api/lab/status`) detected:

| Component | Status | Notes |
| --- | --- | --- |
| `XRAY_LAB_RUNNER_URL` | **MISSING** | No remote isolated sandbox runner configured |
| Android SDK (`ANDROID_SDK_ROOT`) | **MISSING** | Not installed |
| `adb` (Android Debug Bridge) | **MISSING** | Not installed |
| `emulator` (Android Emulator) | **MISSING** | Not installed |
| `avdmanager` | **MISSING** | Not installed |
| `qemu-system-x86_64` | **MISSING** | Not installed |
| Docker / Podman | **MISSING** | Not installed |
| `wsl.exe` | Present | Standard Windows binary; does **not** provide an isolated Android emulator |

Because a secure disposable emulator environment is not available on this host, **X-RAY LAB runs honestly in Integration-Interface & Observation-Import mode** — any attempt to start server-side execution returns `HTTP 503 SANDBOX_UNAVAILABLE` with `executedOnAppServer: false`.

---

## Required Isolated Architecture (For Enabling Live Execution)

Never install or run untrusted APKs inside the Project X-Ray web/API container or host. Deploy a **separate disposable worker VM**:

1. **Separate Hypervisor / VM** running Linux with KVM (or dedicated Windows Hyper-V VM) containing no host credentials, no personal files, and no access to Project X-Ray's SQLite DB.
2. **Disposable Android Emulator (AVD)** launched with read-only system images and ephemeral overlays (`-no-snapshot-save -wipe-data`).
3. **Isolated Virtual Network** supporting one of three enforced policies:
   - `airgapped`: Zero outbound routing, loopback/isolated virtual interface only.
   - `sinkhole-dns`: Captures DNS queries and returns synthetic sinkhole answers without forwarding to the internet.
   - `monitored-proxy`: Routes traffic through an isolated inspection proxy with egress allow/deny controls.
4. **Strict Resource & Time Caps** (enforced by server Zod schema and runner cgroups/hypervisor):
   - CPU: `1–4` cores
   - RAM: `512–4096` MB
   - Disk: `512–8192` MB
   - Duration: `15–300` seconds
5. **Mandatory Teardown** destroying the AVD snapshot and returning a destruction receipt after every session.
6. **Ethical Guardrails:** Strictly defensive observation only. No stealth, anti-analysis evasion, persistence, credential theft, or exploitation features.

---

## Connecting an External Isolated Runner

Set these environment variables in `.env` on the Project X-Ray server (do not expose the runner to the public internet):

```env
XRAY_LAB_RUNNER_URL=https://lab-runner.internal.example
XRAY_LAB_RUNNER_TOKEN=<strong-random-bearer-token>
```

### Required Runner REST Contract

| Endpoint | Method | Description |
| --- | --- | --- |
| `/v1/health` | `GET` | Returns `200 OK` when hypervisor + disposable AVD pool are healthy |
| `/v1/sessions` | `POST` | Provisions disposable AVD, applies isolation policy & resource caps, returns `{ remoteSessionId, status, observations? }` |
| `/v1/sessions/:id/destroy` | `POST` | Terminates emulator, wipes ephemeral disk/overlay, returns `{ destroyed: true, receipt }` |

All calls include `Authorization: Bearer <XRAY_LAB_RUNNER_TOKEN>` when configured.

---

## Importing Real External Observation Bundles

If you run an authorized APK inside your own offline disposable Android emulator, you can import the resulting structured observation JSON via **X-RAY LAB → Import Observations** (or `POST /api/lab/sessions/:id/import-observations`):

```json
{
  "emulatorInfo": {
    "platform": "android-avd-linux-kvm",
    "androidVersion": "14",
    "apiLevel": 34,
    "imageLabel": "google_apis_x86_64",
    "networkMode": "sinkhole-dns",
    "disposableId": "avd-temp-001"
  },
  "startup": [{ "timestamp": "2026-12-26T00:00:01Z", "component": "MainActivity", "event": "displayed", "launchTimeMs": 640, "coldStart": true }],
  "permissions": [{ "timestamp": "2026-12-26T00:00:02Z", "permission": "android.permission.CAMERA", "caller": "com.example.app", "outcome": "requested" }],
  "processes": [{ "timestamp": "2026-12-26T00:00:01Z", "pid": 4120, "name": "com.example.app", "uid": 10142, "rssKb": 84200, "threads": 18, "state": "running" }],
  "fileActivity": [{ "timestamp": "2026-12-26T00:00:03Z", "operation": "write", "path": "/data/user/0/com.example.app/cache/state.bin", "process": "com.example.app", "bytes": 128 }],
  "network": [{ "timestamp": "2026-12-26T00:00:04Z", "protocol": "https", "destinationIp": "192.0.2.10", "destinationPort": 443, "hostname": "api.example.invalid", "direction": "outbound", "bytesSent": 240, "bytesReceived": 0, "blockedByPolicy": true }],
  "dns": [{ "timestamp": "2026-12-26T00:00:04Z", "query": "api.example.invalid", "recordType": "A", "responseCode": "NOERROR", "resolvedIps": ["192.0.2.10"], "sinkholed": true }],
  "crashes": [],
  "runtimeErrors": [{ "timestamp": "2026-12-26T00:00:05Z", "severity": "error", "tag": "AppNet", "message": "Network blocked by isolated policy" }],
  "timeline": [{ "timestamp": "2026-12-26T00:00:01Z", "category": "startup", "summary": "Cold start MainActivity", "detail": "640ms" }],
  "limitations": ["No user interaction script executed beyond launch."]
}
```

Imported bundles are always labeled `provenance: "imported-external-emulator"` and correlated side-by-side against static APK/DEX evidence without altering or fabricating results.
