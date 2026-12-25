export type ArtifactKind =
  | "javascript"
  | "electron"
  | "apk"
  | "pe"
  | "elf"
  | "dotnet"
  | "har"
  | "wasm"
  | "archive"
  | "directory"
  | "file";

export type JobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info" | "unknown";

export interface ProjectRecord {
  id: string;
  name: string;
  description: string;
  targetType: ArtifactKind;
  primarySha256: string | null;
  authorizedNote: string;
  createdAt: string;
  updatedAt: string;
}

export interface ProjectSummary extends ProjectRecord {
  artifactCount: number;
  jobCount: number;
  activeJobCount: number;
  evidenceCount: number;
  findingCount: number;
  openUnknownCount: number;
}

export interface ArtifactRecord {
  id: string;
  projectId: string;
  name: string;
  sha256: string;
  sizeBytes: number;
  mimeType: string;
  detectedKind: ArtifactKind;
  localPath: string;
  isDirectory: boolean;
  sourceMode: "upload" | "local-path";
  createdAt: string;
}

export interface JobRecord {
  id: string;
  projectId: string;
  artifactId: string;
  toolName: string;
  args: Record<string, unknown>;
  status: JobStatus;
  progressPct: number;
  stage: string;
  evidenceId: string | null;
  errorText: string | null;
  durationMs: number | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface EvidenceRecordSummary {
  evidenceId: string;
  projectId: string;
  artifactId: string | null;
  jobId: string | null;
  operation: string;
  providerId: string | null;
  providerName: string | null;
  confidence: string | null;
  authority: string | null;
  subjectSha256: string | null;
  summary: Record<string, unknown>;
  limitations: string[];
  untrusted: boolean;
  createdAt: string;
}

export interface FindingRecord {
  id: string;
  projectId: string;
  evidenceId: string;
  ruleId: string;
  title: string;
  severity: FindingSeverity;
  status: string;
  observation: string;
  remediation: string;
  location: string;
  createdAt: string;
}

export interface UnknownRecord {
  id: string;
  projectId: string;
  evidenceId: string | null;
  description: string;
  reason: string;
  status: "open" | "resolved" | "accepted";
  createdAt: string;
}

export type CopilotProviderId = "deterministic" | "gemini" | "openai-compat" | "anthropic";

export interface CopilotCitation {
  evidenceId: string;
  label: string;
  location: string;
  kind: "evidence" | "apk" | "dex" | "binary" | "finding" | "comparison";
}

export interface CopilotMessageMetadata {
  providerUsed: CopilotProviderId;
  modelUsed: string | null;
  analysisScope: "static-only";
  executedTarget: false;
  factsCount?: number;
  hypothesesCount?: number;
  unknownsCount?: number;
  comparisonId?: string | null;
  fallbackReason?: string | null;
  intent?: string;
  citations?: CopilotCitation[];
}

export interface CopilotMessage {
  id: string;
  projectId: string;
  role: "user" | "assistant";
  mode: CopilotProviderId;
  content: string;
  citedEvidenceIds: string[];
  metadata?: CopilotMessageMetadata | null;
  createdAt: string;
}

export interface CopilotContextSummary {
  projectId: string | null;
  projectName: string | null;
  targetType: string | null;
  primarySha256: string | null;
  comparisonId: string | null;
  comparisonLabel: string | null;
  counts: {
    artifacts: number;
    evidence: number;
    findings: number;
    unknowns: number;
    apkAnalyses: number;
    staticAnalyses: number;
    binaryAnalyses: number;
    securityRulesTriggered: number;
    comparisonsAvailable: number;
  };
  riskScore: { score: number; band: string } | null;
  analysisScope: "static-only";
  hasEvidence: boolean;
}

export interface ScanPlanItem {
  toolName: string;
  label: string;
  reason: string;
  args: Record<string, unknown>;
}

export interface ProviderStatusItem {
  id: string;
  name: string;
  version: string | null;
  status: string;
  code: string | null;
  reason: string;
  remediation: string | null;
}

export interface ToolAvailabilityGroup {
  available: boolean;
  reason: string;
  count: number;
  sampleNames: string[];
  names: string[];
}

export interface EngineStatusResponse {
  connected: boolean;
  checkedAt: string;
  reaSource: string;
  reaPath: string | null;
  serverName: string | null;
  serverVersion: string | null;
  protocolVersion: string | null;
  platform: string;
  nodeVersion: string;
  catalogCounts: {
    cliCommands: number;
    mcpTools: number;
    mcpPrompts: number;
  } | null;
  toolTotals: {
    total: number;
    availableNow: number;
    targetRequired: number;
    providerUnavailable: number;
    providerMissing: number;
    unsupportedHost: number;
  };
  providers: ProviderStatusItem[];
  groups: ToolAvailabilityGroup[];
  copilot: {
    provider: "gemini" | "openai-compat" | "deterministic";
    model: string | null;
  };
  error: string | null;
}

export interface DashboardOverview {
  totals: {
    projects: number;
    artifacts: number;
    jobs: number;
    runningJobs: number;
    evidence: number;
    findings: number;
    highFindings: number;
    openUnknowns: number;
  };
  findingsBySeverity: Array<{ severity: string; count: number }>;
  artifactsByKind: Array<{ kind: string; count: number }>;
  recentJobs: JobRecord[];
  recentProjects: ProjectSummary[];
}

export interface CompareResult {
  leftProjectId: string;
  rightProjectId: string;
  leftName: string;
  rightName: string;
  leftSha256: string | null;
  rightSha256: string | null;
  sha256Match: boolean;
  entropyDiff: {
    left: number | null;
    right: number | null;
    delta: number | null;
  };
  findingsDelta: {
    added: FindingRecord[];
    removed: FindingRecord[];
    sharedCount: number;
  };
  unknownsCountDiff: {
    left: number;
    right: number;
    delta: number;
  };
  stringsDiff: {
    addedSample: string[];
    removedSample: string[];
    leftCount: number;
    rightCount: number;
  };
  reaCompareEvidenceId: string | null;
  reaCompareSummary: Record<string, unknown> | null;
}

export interface UserProfile {
  id: string;
  email: string;
  displayName: string;
  role: string;
  organization: string;
  createdAt: string;
}

export interface StringIntelligenceItem {
  projectId: string;
  projectName: string;
  evidenceId: string;
  offset: number;
  encoding: string;
  value: string;
  category: "url" | "ip" | "path" | "permission" | "secret-keyword" | "general";
}

export interface PermissionIntelligenceResponse {
  apkProjectCount: number;
  jadxInstalled: boolean;
  apktoolInstalled: boolean;
  detectedPermissions: Array<{
    permission: string;
    projectId: string;
    projectName: string;
    evidenceId: string;
    source: string;
    riskNote: string;
  }>;
  note: string;
}

export interface LibraryIntelligenceItem {
  name: string;
  kind: "pe-dll" | "toolchain" | "package-string";
  detail: string;
  projectId: string;
  projectName: string;
  evidenceId: string;
}

export interface HistoryJobItem extends JobRecord {
  projectName: string;
  targetType: ArtifactKind;
}
