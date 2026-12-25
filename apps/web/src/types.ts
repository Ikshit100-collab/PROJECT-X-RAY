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

export interface HistoryJobItem extends JobRecord {
  projectName: string;
  targetType: ArtifactKind;
}

export type LabNetworkMode = "airgapped" | "sinkhole-dns" | "monitored-proxy";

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

export interface LabSessionLogEntry {
  id: string;
  sessionId: string;
  timestamp: string;
  level: "info" | "warn" | "error" | "security";
  category: string;
  message: string;
  detail: Record<string, unknown>;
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
  startup: Array<{ timestamp: string; component: string; event: string; launchTimeMs: number | null; coldStart: boolean | null }>;
  permissions: Array<{ timestamp: string; permission: string; caller: string | null; outcome: string }>;
  processes: Array<{ timestamp: string; pid: number; name: string; uid: number | null; rssKb: number | null; threads: number | null; state: string }>;
  fileActivity: Array<{ timestamp: string; operation: string; path: string; process: string | null; bytes: number | null }>;
  network: Array<{ timestamp: string; protocol: string; destinationIp: string; destinationPort: number; hostname: string | null; direction: string; bytesSent: number | null; bytesReceived: number | null; blockedByPolicy: boolean }>;
  dns: Array<{ timestamp: string; query: string; recordType: string; responseCode: string; resolvedIps: string[]; sinkholed: boolean }>;
  crashes: Array<{ timestamp: string; process: string; signalOrException: string; message: string; stackPreview: string | null }>;
  runtimeErrors: Array<{ timestamp: string; severity: string; tag: string; message: string }>;
  timeline: Array<{ timestamp: string; category: string; summary: string; detail: string | null }>;
  limitations: string[];
}

export interface LabSessionRecord {
  id: string;
  projectId: string | null;
  apkAnalysisId: string | null;
  targetName: string;
  targetSha256: string | null;
  status: string;
  runnerMode: "unavailable" | "remote-runner" | "external-import";
  executionAttempted: boolean;
  serverExecutionBlocked: boolean;
  authorization: { purposeNote: string; authorizedAt: string; authorizedByEmail: string | null };
  isolationPolicy: { networkMode: LabNetworkMode };
  resourceLimits: { cpuCores: number; memoryMb: number; diskMb: number; maxDurationSec: number };
  remoteSessionId: string | null;
  observations: LabObservationBundle | null;
  environmentDestroyedAt: string | null;
  destructionStatus: string;
  destructionReceipt: string | null;
  statusReason: string;
  createdAt: string;
  updatedAt: string;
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

export interface CopilotProviderPublicInfo {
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
  providers: CopilotProviderPublicInfo[];
  updatedAt: string | null;
}

export interface CopilotConversationSummary {
  projectId: string;
  projectName: string;
  targetType: string;
  messageCount: number;
  lastMessageAt: string;
  lastSnippet: string;
}

export interface ScanPlanItem {
  toolName: string;
  label: string;
  reason: string;
  args: Record<string, unknown>;
}

export interface ProjectDetail {
  project: ProjectRecord;
  artifacts: ArtifactRecord[];
  jobs: JobRecord[];
  evidence: EvidenceRecordSummary[];
  findings: FindingRecord[];
  unknowns: UnknownRecord[];
  copilotMessages: CopilotMessage[];
  recommendedPlan: ScanPlanItem[];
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
  providers: Array<{
    id: string;
    name: string;
    version: string | null;
    status: string;
    code: string | null;
    reason: string;
    remediation: string | null;
  }>;
  groups: Array<{
    available: boolean;
    reason: string;
    count: number;
    sampleNames: string[];
    names: string[];
  }>;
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
}

export interface UserProfile {
  id: string;
  email: string;
  displayName: string;
  role: string;
  organization: string;
  createdAt: string;
}

export interface WorkspaceProfile {
  displayName: string;
  email: string;
  role: string;
  organization: string;
  retentionDays: number;
}

export interface StringIntelligenceResponse {
  items: Array<{
    projectId: string;
    projectName: string;
    evidenceId: string;
    offset: number;
    encoding: string;
    value: string;
    category: "url" | "ip" | "path" | "permission" | "secret-keyword" | "general";
  }>;
  counts: Record<string, number>;
  total: number;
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

export interface ApkAnalysisSummary {
  id: string;
  projectId: string | null;
  fileName: string;
  packageName: string | null;
  appLabel: string | null;
  versionName: string | null;
  sha256: string;
  sha1: string;
  sizeBytes: number;
  permissionCount: number;
  componentCount: number;
  findingCount: number;
  createdAt: string;
}

export interface ApkComponentInfo {
  kind: string;
  name: string;
  exported: boolean | null;
  exportedSource: string;
  enabled: boolean;
  permission: string | null;
  targetActivity: string | null;
  authorities: string | null;
  launchMode: string | null;
  intentFilters: Array<{
    actions: string[];
    categories: string[];
    dataSchemes: string[];
    dataHosts: string[];
    dataMimeTypes: string[];
  }>;
  securityFlags: string[];
}

export interface ApkAnalysisDetail {
  id: string;
  projectId: string | null;
  analyzedAt: string;
  durationMs: number;
  file: { name: string; sizeBytes: number; sha256: string; sha1: string; isValidApk: boolean };
  app: {
    label: string | null;
    labelRaw: string | null;
    packageName: string | null;
    versionName: string | null;
    versionCode: number | null;
    minSdkVersion: number | null;
    targetSdkVersion: number | null;
    maxSdkVersion: number | null;
    compileSdkVersion: number | null;
    platformBuildVersionName: string | null;
    debuggable: boolean | null;
    allowBackup: boolean | null;
    usesCleartextTraffic: boolean | null;
    testOnly: boolean | null;
    extractNativeLibs: boolean | null;
    networkSecurityConfigRef: string | null;
    icon: { extracted: boolean; path: string | null; mimeType: string | null; sizeBytes: number; dataUri: string | null };
  };
  manifest: { parsed: boolean; format: string; rawXml: string | null; parseWarnings: string[] };
  permissions: Array<{
    name: string;
    declarationTag: string;
    maxSdkVersion: number | null;
    protectionLevel: string | null;
    riskLevel: "dangerous" | "signature" | "normal" | "unknown";
    description: string;
  }>;
  components: {
    activities: ApkComponentInfo[];
    activityAliases: ApkComponentInfo[];
    services: ApkComponentInfo[];
    receivers: ApkComponentInfo[];
    providers: ApkComponentInfo[];
    totals: { all: number; exported: number; exportedWithoutPermission: number };
  };
  networkSecurity: {
    present: boolean;
    configPath: string | null;
    manifestUsesCleartextTraffic: boolean | null;
    baseCleartextPermitted: boolean | null;
    debugOverridesPresent: boolean;
    trustsUserCertificates: boolean;
    trustsSystemCertificates: boolean;
    domainConfigs: Array<{
      domains: string[];
      cleartextPermitted: boolean | null;
      trustsUserCAs: boolean;
      pinnedDigestsCount: number;
    }>;
    rawXml: string | null;
    findings: string[];
  };
  signing: {
    hasV1MetaInf: boolean;
    schemes: string[];
    certificates: Array<{
      scheme: string;
      index: number;
      sha256: string | null;
      sha1: string | null;
      subject: string | null;
      issuer: string | null;
      serialNumber: string | null;
      validFrom: string | null;
      validTo: string | null;
      keyAlgorithm: string | null;
      minSdk: number | null;
      maxSdk: number | null;
      matchesApk: boolean | null;
      selfSigned: boolean | null;
    }>;
    reaEvidenceId: string | null;
    verificationNote: string;
  };
  structure: {
    totalEntries: number;
    totalCompressedBytes: number;
    totalUncompressedBytes: number;
    dexFiles: Array<{ path: string; sizeBytes: number; dexVersion: string | null }>;
    nativeLibs: Record<string, Array<{ path: string; name: string; sizeBytes: number }>>;
    nativeAbis: string[];
    hasResourcesArsc: boolean;
    hasAssets: boolean;
    assetCount: number;
    resourceCount: number;
    metaInfFiles: string[];
    encryptedEntryCount: number;
    suspiciousPaths: string[];
    largestEntries: Array<{ path: string; uncompressedSize: number; category: string }>;
  };
  findings: Array<{
    id: string;
    severity: "critical" | "high" | "medium" | "low" | "info";
    title: string;
    observation: string;
    remediation: string;
    location: string;
  }>;
  limitations: string[];
  errors: string[];
}

export interface StaticAnalysisSummary {
  id: string;
  apkAnalysisId: string | null;
  projectId: string | null;
  targetName: string;
  targetSha256: string;
  dexCount: number;
  classCount: number;
  confirmedCount: number;
  heuristicCount: number;
  createdAt: string;
}

export interface StaticFinding {
  id: string;
  ruleId: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: "confirmed" | "heuristic";
  category: string;
  technicalEvidence: string;
  location: string;
  explanation: string;
  potentialImpact: string;
  remediation: string;
}

export interface StaticAnalysisDetail {
  id: string;
  apkAnalysisId: string | null;
  projectId: string | null;
  targetName: string;
  targetSha256: string;
  analyzedAt: string;
  durationMs: number;
  dexFiles: Array<{
    path: string;
    sizeBytes: number;
    version: string;
    checksumHex: string;
    signatureSha1Hex: string;
    stringCount: number;
    typeCount: number;
    protoCount: number;
    fieldCount: number;
    methodCount: number;
    classDefCount: number;
    truncated: boolean;
  }>;
  packages: Array<{ name: string; classCount: number }>;
  classes: Array<{
    descriptor: string;
    name: string;
    packageName: string;
    superClass: string | null;
    interfaces: string[];
    accessFlags: string[];
    sourceFile: string | null;
    isKotlinHint: boolean;
    isObfuscatedNameHint: boolean;
  }>;
  classesTotal: number;
  methodsSample: Array<{
    className: string;
    name: string;
    signature: string;
    returnType: string;
    parameterTypes: string[];
    dexPath: string;
  }>;
  methodsTotal: number;
  fieldsSample: Array<{ className: string; name: string; type: string; dexPath: string }>;
  fieldsTotal: number;
  hierarchy: Array<{ className: string; superClass: string | null; interfaces: string[] }>;
  apiUsage: Array<{ category: string; className: string; methodName: string; signature: string; dexPath: string; note: string }>;
  reflectionIndicators: Array<{ category: string; className: string; methodName: string; signature: string; dexPath: string; note: string }>;
  cryptoUsage: Array<{ category: string; className: string; methodName: string; signature: string; dexPath: string; note: string }>;
  cryptoWeakConstants: Array<{ value: string; location: string; note: string }>;
  webviewIndicators: Array<{ category: string; className: string; methodName: string; signature: string; dexPath: string; note: string }>;
  urls: Array<{ url: string; scheme: string; domain: string; isCleartext: boolean; location: string }>;
  uniqueDomains: string[];
  credentialHits: Array<{
    ruleId: string;
    patternName: string;
    confidence: "heuristic";
    maskedValue: string;
    entropy: number;
    location: string;
    note: string;
  }>;
  permissionCombinations: Array<{
    name: string;
    permissions: string[];
    severity: string;
    explanation: string;
    potentialImpact: string;
  }>;
  findings: StaticFinding[];
  counts: {
    confirmedFindings: number;
    heuristicFindings: number;
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  limitations: string[];
}

export interface BinaryAnalysisSummary {
  id: string;
  projectId: string | null;
  fileName: string;
  format: string;
  architecture: string;
  sha256: string;
  sizeBytes: number;
  sectionCount: number;
  symbolCount: number;
  createdAt: string;
}

export interface BinaryAnalysisDetail {
  id: string;
  projectId: string | null;
  analyzedAt: string;
  durationMs: number;
  file: { name: string; sizeBytes: number; sha256: string; sha1: string };
  format: string;
  architecture: string;
  bits: number | null;
  endianness: string | null;
  entryPoint: string | null;
  fileType: string;
  headerFields: Array<{ label: string; value: string }>;
  sections: Array<{ name: string; type: string; virtualAddress: string; fileOffset: number; size: number; flags: string[]; entropy: number | null }>;
  segments: Array<{ name: string; type: string; virtualAddress: string; fileOffset: number; fileSize: number; virtualSize: number; flags: string[] }>;
  symbols: Array<{ name: string; address: string; size: number; type: string; binding: string; source: string }>;
  symbolsTotal: number;
  imports: Array<{ library: string; symbols: string[]; functionCount: number; delayLoad: boolean }>;
  exports: string[];
  dependencies: string[];
  relocations: Array<{ offset: string; type: string; symbolName: string | null; section: string | null }>;
  relocationsTotal: number;
  strings: Array<{ offset: number; length: number; value: string }>;
  stringsScannedBytes: number;
  entropy: { overall: number; blockSize: number; blocks: Array<{ offset: number; length: number; entropy: number }> };
  limitations: string[];
}

export interface HexWindowResponse {
  binaryId: string;
  fileSize: number;
  offset: number;
  length: number;
  bytesPerRow: number;
  rows: Array<{ offset: number; hex: string[]; ascii: string }>;
}

export interface BinaryCompareResult {
  leftId: string;
  rightId: string;
  leftName: string;
  rightName: string;
  sha256Match: boolean;
  formatMatch: boolean;
  archMatch: boolean;
  sizeDiffBytes: number;
  entropyDelta: number;
  sectionsAdded: string[];
  sectionsRemoved: string[];
  depsAdded: string[];
  depsRemoved: string[];
  symbolsAdded: string[];
  symbolsRemoved: string[];
  exportsAdded: string[];
  exportsRemoved: string[];
}
