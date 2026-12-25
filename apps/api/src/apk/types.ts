export type ApkComponentKind = "activity" | "activity-alias" | "service" | "receiver" | "provider";

export interface ApkIntentFilter {
  actions: string[];
  categories: string[];
  dataSchemes: string[];
  dataHosts: string[];
  dataMimeTypes: string[];
}

export interface ApkComponentInfo {
  kind: ApkComponentKind;
  name: string;
  exported: boolean | null;
  exportedSource: "explicit" | "inferred-intent-filter" | "inferred-default" | "unknown";
  enabled: boolean;
  permission: string | null;
  targetActivity: string | null;
  authorities: string | null;
  launchMode: string | null;
  intentFilters: ApkIntentFilter[];
  securityFlags: string[];
}

export interface ApkPermissionInfo {
  name: string;
  declarationTag: "uses-permission" | "uses-permission-sdk-23" | "permission";
  maxSdkVersion: number | null;
  protectionLevel: string | null;
  riskLevel: "dangerous" | "signature" | "normal" | "unknown";
  description: string;
}

export interface ApkCertificateInfo {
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
}

export interface ApkNetworkSecurityConfig {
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
}

export interface ApkFileEntrySummary {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  compressionMethod: number;
  encrypted: boolean;
  category: "manifest" | "dex" | "native-lib" | "resource" | "asset" | "signature" | "kotlin" | "other";
}

export interface ApkStructureSummary {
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
  entriesPreview: ApkFileEntrySummary[];
}

export interface ApkSecurityFinding {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  observation: string;
  remediation: string;
  location: string;
}

export interface ApkAnalysisResult {
  schemaVersion: "project-xray.apk.v1";
  id: string;
  projectId: string | null;
  analyzedAt: string;
  durationMs: number;
  file: {
    name: string;
    sizeBytes: number;
    sha256: string;
    sha1: string;
    isValidApk: boolean;
  };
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
    icon: {
      extracted: boolean;
      path: string | null;
      mimeType: string | null;
      sizeBytes: number;
      dataUri: string | null;
    };
  };
  manifest: {
    parsed: boolean;
    format: "binary-axml" | "plain-xml" | "unknown";
    rawXml: string | null;
    parseWarnings: string[];
  };
  permissions: ApkPermissionInfo[];
  components: {
    activities: ApkComponentInfo[];
    activityAliases: ApkComponentInfo[];
    services: ApkComponentInfo[];
    receivers: ApkComponentInfo[];
    providers: ApkComponentInfo[];
    totals: {
      all: number;
      exported: number;
      exportedWithoutPermission: number;
    };
  };
  networkSecurity: ApkNetworkSecurityConfig;
  signing: {
    hasV1MetaInf: boolean;
    schemes: string[];
    certificates: ApkCertificateInfo[];
    reaEvidenceId: string | null;
    verificationNote: string;
  };
  structure: ApkStructureSummary;
  findings: ApkSecurityFinding[];
  limitations: string[];
  errors: string[];
}
