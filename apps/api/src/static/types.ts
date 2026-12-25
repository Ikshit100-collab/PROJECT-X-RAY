export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type FindingConfidence = "confirmed" | "heuristic";

export interface StaticFinding {
  id: string;
  ruleId: string;
  name: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  category:
    | "configuration"
    | "component-security"
    | "permissions"
    | "cryptography"
    | "webview"
    | "reflection"
    | "credentials"
    | "network"
    | "code-quality";
  technicalEvidence: string;
  location: string;
  explanation: string;
  potentialImpact: string;
  remediation: string;
}

export interface DexHeaderMetadata {
  path: string;
  sizeBytes: number;
  version: string;
  checksumHex: string;
  signatureSha1Hex: string;
  endianTag: string;
  stringCount: number;
  typeCount: number;
  protoCount: number;
  fieldCount: number;
  methodCount: number;
  classDefCount: number;
  truncated: boolean;
}

export interface DexClassSummary {
  descriptor: string;
  name: string;
  packageName: string;
  superClass: string | null;
  interfaces: string[];
  accessFlags: string[];
  sourceFile: string | null;
  isKotlinHint: boolean;
  isObfuscatedNameHint: boolean;
}

export interface DexMethodSummary {
  className: string;
  name: string;
  signature: string;
  returnType: string;
  parameterTypes: string[];
  dexPath: string;
}

export interface DexFieldSummary {
  className: string;
  name: string;
  type: string;
  dexPath: string;
}

export interface ApiUsageMatch {
  category: "reflection" | "cryptography" | "webview" | "network" | "dynamic-loading" | "storage" | "ipc" | "sensitive-api";
  className: string;
  methodName: string;
  signature: string;
  dexPath: string;
  note: string;
}

export interface CredentialHit {
  ruleId: string;
  patternName: string;
  confidence: "heuristic";
  maskedValue: string;
  entropy: number;
  location: string;
  note: string;
}

export interface ExtractedUrlItem {
  url: string;
  scheme: string;
  domain: string;
  isCleartext: boolean;
  location: string;
}

export interface StaticAnalysisResult {
  schemaVersion: "project-xray.static.v1";
  id: string;
  apkAnalysisId: string | null;
  projectId: string | null;
  targetName: string;
  targetSha256: string;
  analyzedAt: string;
  durationMs: number;
  dexFiles: DexHeaderMetadata[];
  packages: Array<{ name: string; classCount: number }>;
  classes: DexClassSummary[];
  classesTotal: number;
  methodsSample: DexMethodSummary[];
  methodsTotal: number;
  fieldsSample: DexFieldSummary[];
  fieldsTotal: number;
  hierarchy: Array<{ className: string; superClass: string | null; interfaces: string[] }>;
  apiUsage: ApiUsageMatch[];
  reflectionIndicators: ApiUsageMatch[];
  cryptoUsage: ApiUsageMatch[];
  cryptoWeakConstants: Array<{ value: string; location: string; note: string }>;
  webviewIndicators: ApiUsageMatch[];
  urls: ExtractedUrlItem[];
  uniqueDomains: string[];
  credentialHits: CredentialHit[];
  permissionCombinations: Array<{
    name: string;
    permissions: string[];
    severity: FindingSeverity;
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
