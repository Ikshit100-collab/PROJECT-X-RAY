export type ExtIntelProviderId = "osv" | "nvd" | "virustotal" | "packages" | "android-docs";

export interface ExtIntelProviderPublic {
  id: ExtIntelProviderId;
  label: string;
  description: string;
  enabled: boolean;
  requiresKey: boolean;
  hasKey: boolean;
  keySource: "none" | "env" | "encrypted-db";
  keyPreview: string | null;
  rateLimitLabel: string;
  dataSentPolicy: string;
  sourceHomeUrl: string;
}

export interface ExtIntelConfigPublic {
  cacheTtlHours: number;
  fileUploadAllowed: false;
  encryption: {
    algorithm: "aes-256-gcm";
    keySource: "env:XRAY_MASTER_KEY" | "local-keyfile";
  };
  providers: ExtIntelProviderPublic[];
  cacheStats: { entries: number; historyCount: number };
  updatedAt: string | null;
}

export interface ExtIntelEnvelope<T> {
  provider: ExtIntelProviderId;
  sourceAttribution: string;
  sourceUrl: string;
  provenance: "external-intelligence";
  localConfirmation: false;
  distinctionNotice: string;
  status: "ok" | "disabled" | "rate_limited" | "unavailable" | "not_found" | "no_key";
  cached: boolean;
  stale: boolean;
  lastCheckedAt: string;
  expiresAt: string | null;
  error: string | null;
  data: T | null;
}

export interface OsvVulnMatch {
  id: string;
  aliases: string[];
  summary: string;
  severity: string | null;
  published: string | null;
  modified: string | null;
  referenceUrl: string;
}

export interface NvdCveMatch {
  cveId: string;
  description: string;
  cvssScore: number | null;
  cvssSeverity: string | null;
  published: string | null;
  lastModified: string | null;
  referenceUrl: string;
}

export interface VirusTotalHashReport {
  sha256: string;
  fileUploadPerformed: false;
  detectionSummary: {
    malicious: number;
    suspicious: number;
    undetected: number;
    harmless: number;
    timeout: number;
  };
  reputation: number | null;
  typeDescription: string | null;
  meaningfulName: string | null;
  lastAnalysisDate: string | null;
  referenceUrl: string;
}

export interface PackageMetadataResult {
  registry: "npm" | "maven" | "pypi";
  name: string;
  latestVersion: string | null;
  description: string | null;
  license: string | null;
  homepage: string | null;
  lastPublished: string | null;
  referenceUrl: string;
}

export interface AndroidDocEntry {
  key: string;
  category: "permission" | "manifest" | "network" | "sdk" | "security";
  title: string;
  summary: string;
  securityNote: string;
  officialUrl: string;
  source: "offline-curated-reference";
}

export interface ExtIntelHistoryEntry {
  id: string;
  projectId: string | null;
  provider: ExtIntelProviderId;
  lookupType: string;
  query: string;
  status: string;
  matchCount: number;
  cached: boolean;
  sourceUrl: string;
  errorText: string | null;
  checkedAt: string;
}
