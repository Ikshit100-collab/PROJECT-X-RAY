export type LabSessionStatus =
  | "blocked_no_infra"
  | "authorized_awaiting_runner"
  | "provisioning"
  | "running"
  | "completed"
  | "destroyed"
  | "failed"
  | "imported";

export type LabNetworkMode = "airgapped" | "sinkhole-dns" | "monitored-proxy";

export interface LabResourceLimits {
  cpuCores: number;       // 1..4
  memoryMb: number;       // 512..4096
  diskMb: number;         // 512..8192
  maxDurationSec: number; // 15..300
}

export interface LabAuthorizationRecord {
  authorized: true;
  ownerConfirmed: true;
  noProductionDataConfirmed: true;
  isolatedNetworkAcknowledged: true;
  disposableTeardownAcknowledged: true;
  purposeNote: string;
  authorizedByUserId: string | null;
  authorizedByEmail: string | null;
  authorizedAt: string;
}

export interface LabIsolationPolicy {
  networkMode: LabNetworkMode;
  mountHostFiles: false;
  forwardHostCredentials: false;
  allowProductionAccounts: false;
  disposableSnapshotReset: true;
  enforceHostIsolation: true;
  antiEvasionPolicy: "no-stealth-no-evasion-no-persistence-no-exploitation";
}

export interface LabStartupObservation {
  timestamp: string;
  component: string;
  event: string;
  launchTimeMs: number | null;
  coldStart: boolean | null;
}

export interface LabPermissionRequestObservation {
  timestamp: string;
  permission: string;
  caller: string | null;
  outcome: "requested" | "granted" | "denied" | "unknown";
}

export interface LabProcessObservation {
  timestamp: string;
  pid: number;
  name: string;
  uid: number | null;
  rssKb: number | null;
  threads: number | null;
  state: string;
}

export interface LabFileActivityObservation {
  timestamp: string;
  operation: "open" | "read" | "write" | "create" | "delete" | "chmod" | "rename";
  path: string;
  process: string | null;
  bytes: number | null;
}

export interface LabNetworkObservation {
  timestamp: string;
  protocol: "tcp" | "udp" | "http" | "https" | "tls" | "other";
  destinationIp: string;
  destinationPort: number;
  hostname: string | null;
  direction: "outbound" | "inbound";
  bytesSent: number | null;
  bytesReceived: number | null;
  blockedByPolicy: boolean;
}

export interface LabDnsObservation {
  timestamp: string;
  query: string;
  recordType: string;
  responseCode: string;
  resolvedIps: string[];
  sinkholed: boolean;
}

export interface LabCrashObservation {
  timestamp: string;
  process: string;
  signalOrException: string;
  message: string;
  stackPreview: string | null;
}

export interface LabRuntimeErrorObservation {
  timestamp: string;
  severity: "warn" | "error" | "fatal";
  tag: string;
  message: string;
}

export interface LabTimelineEvent {
  timestamp: string;
  category: "lifecycle" | "startup" | "permission" | "process" | "file" | "network" | "dns" | "crash" | "error" | "policy";
  summary: string;
  detail: string | null;
}

export interface LabObservationBundle {
  provenance: "remote-isolated-runner" | "imported-external-emulator";
  emulatorInfo: {
    platform: string;
    androidVersion: string | null;
    apiLevel: number | null;
    imageLabel: string | null;
    networkMode: LabNetworkMode;
    disposableId: string | null;
  };
  collectedAt: string;
  startup: LabStartupObservation[];
  permissions: LabPermissionRequestObservation[];
  processes: LabProcessObservation[];
  fileActivity: LabFileActivityObservation[];
  network: LabNetworkObservation[];
  dns: LabDnsObservation[];
  crashes: LabCrashObservation[];
  runtimeErrors: LabRuntimeErrorObservation[];
  timeline: LabTimelineEvent[];
  limitations: string[];
}

export interface LabSessionLogEntry {
  id: string;
  sessionId: string;
  timestamp: string;
  level: "info" | "warn" | "error" | "security";
  category: string;
  message: string;
  detail: Record<string, unknown>;
}

export interface LabSessionRecord {
  id: string;
  projectId: string | null;
  apkAnalysisId: string | null;
  targetName: string;
  targetSha256: string | null;
  ownerUserId: string | null;
  status: LabSessionStatus;
  runnerMode: "unavailable" | "remote-runner" | "external-import";
  executionAttempted: boolean;
  serverExecutionBlocked: boolean;
  authorization: LabAuthorizationRecord;
  isolationPolicy: LabIsolationPolicy;
  resourceLimits: LabResourceLimits;
  remoteSessionId: string | null;
  observations: LabObservationBundle | null;
  environmentDestroyedAt: string | null;
  destructionStatus: "not_created" | "pending" | "destroyed" | "failed" | "external_user_managed";
  destructionReceipt: string | null;
  statusReason: string;
  createdAt: string;
  updatedAt: string;
}

export interface LabToolProbe {
  id: string;
  label: string;
  required: boolean;
  found: boolean;
  path: string | null;
  notes: string;
}

export interface LabInfrastructureStatus {
  mode: "unavailable" | "remote-configured";
  readyForDynamicExecution: boolean;
  hostExecutionAllowed: false;
  checkedAt: string;
  platform: string;
  remoteRunner: {
    configured: boolean;
    urlMasked: string | null;
    tokenConfigured: boolean;
    reachable: boolean | null;
    message: string;
  };
  hostTools: LabToolProbe[];
  missingRequirements: string[];
  recommendedNextSteps: string[];
  policyNotice: string;
}

export interface StaticDynamicCorrelation {
  hasStaticApk: boolean;
  hasStaticDex: boolean;
  hasDynamicObservations: boolean;
  permissions: {
    declaredAndObserved: string[];
    declaredOnly: string[];
    observedWithoutDeclaration: string[];
  };
  networkDomains: {
    staticAndObserved: string[];
    staticOnly: string[];
    observedOnlyRuntime: string[];
  };
  summary: {
    startupEvents: number;
    permissionEvents: number;
    processCount: number;
    fileEvents: number;
    networkConnections: number;
    dnsQueries: number;
    crashes: number;
    runtimeErrors: number;
    staticFindingsCount: number;
  };
  note: string;
}
