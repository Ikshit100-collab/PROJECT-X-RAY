import type {
  ApkAnalysisDetail,
  ApkAnalysisSummary,
  BinaryAnalysisDetail,
  BinaryAnalysisSummary,
  BinaryCompareResult,
  CompareResult,
  CopilotContextSummary,
  CopilotConversationSummary,
  CopilotMessage,
  CopilotProviderId,
  CopilotProvidersPublicResponse,
  DashboardOverview,
  EngineStatusResponse,
  EvidenceRecordSummary,
  HexWindowResponse,
  HistoryJobItem,
  JobRecord,
  LabInfrastructureStatus,
  LabNetworkMode,
  LabSessionLogEntry,
  LabSessionRecord,
  LibraryIntelligenceItem,
  PermissionIntelligenceResponse,
  ProjectDetail,
  ProjectSummary,
  StaticAnalysisDetail,
  StaticAnalysisSummary,
  StaticDynamicCorrelation,
  StringIntelligenceResponse,
  UnknownRecord,
  UserProfile,
  WorkspaceProfile,
} from "./types";

const TOKEN_KEY = "xray_session_token";
export const API_BASE = ((import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "").trim().replace(/\/+$/, "");

export function apiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  return `${API_BASE}${path.startsWith("/") ? path : `/${path}`}`;
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Ignore storage errors
  }
}

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(apiUrl(url), { ...init, headers });
  const contentType = res.headers.get("content-type") || "";
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    if (contentType.includes("application/json")) {
      try {
        const err = (await res.json()) as { error?: string };
        if (err?.error) message = err.error;
      } catch {
        // Ignore
      }
    }
    throw new Error(message);
  }
  if (!contentType.includes("application/json")) {
    throw new Error(`API returned non-JSON response (${contentType || "unknown"}) for ${url}.`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  overview: () => jsonFetch<DashboardOverview>("/api/overview"),
  engineStatus: (refresh = false) =>
    jsonFetch<EngineStatusResponse>(`/api/engine/status${refresh ? "?refresh=1" : ""}`),
  listProjects: () => jsonFetch<{ projects: ProjectSummary[] }>("/api/projects"),
  getProject: (id: string) => jsonFetch<ProjectDetail>(`/api/projects/${encodeURIComponent(id)}`),
  deleteProject: (id: string) =>
    jsonFetch<{ deleted: boolean }>(`/api/projects/${encodeURIComponent(id)}`, { method: "DELETE" }),
  uploadScan: async (file: File, projectName: string, description: string) => {
    const fd = new FormData();
    fd.append("projectName", projectName);
    fd.append("description", description);
    fd.append("authorizedNote", "Owner-authorized upload via Project X-Ray UI");
    fd.append("file", file);
    return jsonFetch<{ project: { id: string; name: string }; jobs: JobRecord[] }>("/api/scans/upload", {
      method: "POST",
      body: fd,
    });
  },
  localScan: (path: string, projectName: string, description: string, authorized: boolean) =>
    jsonFetch<{ project: { id: string; name: string }; jobs: JobRecord[] }>("/api/scans/local", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, projectName, description, authorized }),
    }),
  runTool: (projectId: string, artifactId: string, toolName: string) =>
    jsonFetch<{ job: JobRecord }>(`/api/projects/${encodeURIComponent(projectId)}/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ artifactId, toolName }),
    }),
  getEvidence: (evidenceId: string) =>
    jsonFetch<{ summary: EvidenceRecordSummary; full: Record<string, unknown> | null }>(
      `/api/evidence/${encodeURIComponent(evidenceId)}`
    ),
  updateUnknown: (id: string, status: UnknownRecord["status"]) =>
    jsonFetch<{ unknown: UnknownRecord }>(`/api/unknowns/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    }),
  compare: (leftProjectId: string, rightProjectId: string) =>
    jsonFetch<CompareResult>("/api/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ leftProjectId, rightProjectId }),
    }),
  askCopilot: (projectId: string, question: string, comparisonId?: string | null) =>
    jsonFetch<{ userMessage: CopilotMessage; assistantMessage: CopilotMessage; contextSummary: CopilotContextSummary }>(
      `/api/projects/${encodeURIComponent(projectId)}/copilot`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question, comparisonId: comparisonId || undefined }),
      }
    ),
  copilotAsk: (payload: { projectId?: string | null; comparisonId?: string | null; question: string }) =>
    jsonFetch<{ userMessage: CopilotMessage; assistantMessage: CopilotMessage; contextSummary: CopilotContextSummary }>(
      "/api/copilot/ask",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),
  copilotThread: (projectId: string) =>
    jsonFetch<{ messages: CopilotMessage[]; contextSummary: CopilotContextSummary }>(
      `/api/projects/${encodeURIComponent(projectId)}/copilot`
    ),
  copilotClearThread: (projectId: string) =>
    jsonFetch<{ cleared: boolean; deleted: number }>(
      `/api/projects/${encodeURIComponent(projectId)}/copilot`,
      { method: "DELETE" }
    ),
  copilotContextSummary: (projectId?: string | null, comparisonId?: string | null) => {
    const p = new URLSearchParams();
    if (projectId) p.set("projectId", projectId);
    if (comparisonId) p.set("comparisonId", comparisonId);
    const qs = p.toString();
    return jsonFetch<CopilotContextSummary>(`/api/copilot/context-summary${qs ? `?${qs}` : ""}`);
  },
  copilotConversations: () =>
    jsonFetch<{ conversations: CopilotConversationSummary[] }>("/api/copilot/conversations"),
  copilotProviders: () =>
    jsonFetch<CopilotProvidersPublicResponse>("/api/copilot/providers"),
  copilotSaveConfig: (payload: {
    activeProvider: CopilotProviderId;
    provider?: Exclude<CopilotProviderId, "deterministic">;
    model?: string;
    baseUrl?: string;
    apiKey?: string;
  }) =>
    jsonFetch<CopilotProvidersPublicResponse>("/api/copilot/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  copilotDeleteKey: (provider: Exclude<CopilotProviderId, "deterministic">) =>
    jsonFetch<CopilotProvidersPublicResponse>(`/api/copilot/config/key/${encodeURIComponent(provider)}`, {
      method: "DELETE",
    }),
  copilotTestProvider: (provider?: CopilotProviderId) =>
    jsonFetch<{ ok: boolean; provider: CopilotProviderId; model: string | null; latencyMs: number; message: string }>(
      "/api/copilot/config/test",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider }),
      }
    ),
  listComparisons: () =>
    jsonFetch<{ comparisons: Array<{ id: string; kind: string; leftName: string; rightName: string; createdAt: string }> }>(
      "/api/software-compare"
    ),
  labStatus: () => jsonFetch<LabInfrastructureStatus>("/api/lab/status"),
  labSessions: () => jsonFetch<{ sessions: LabSessionRecord[] }>("/api/lab/sessions"),
  labSessionDetail: (id: string) =>
    jsonFetch<{ session: LabSessionRecord; logs: LabSessionLogEntry[]; correlation: StaticDynamicCorrelation }>(
      `/api/lab/sessions/${encodeURIComponent(id)}`
    ),
  labCreateSession: (payload: {
    projectId?: string | null;
    apkAnalysisId?: string | null;
    targetName: string;
    targetSha256?: string | null;
    networkMode: LabNetworkMode;
    cpuCores: number;
    memoryMb: number;
    diskMb: number;
    maxDurationSec: number;
    authorized: true;
    ownerConfirmed: true;
    noProductionDataConfirmed: true;
    isolatedNetworkAcknowledged: true;
    disposableTeardownAcknowledged: true;
    purposeNote: string;
  }) =>
    jsonFetch<{ session: LabSessionRecord; infrastructure: LabInfrastructureStatus }>("/api/lab/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  labStartSession: (id: string) =>
    jsonFetch<{ session: LabSessionRecord }>(`/api/lab/sessions/${encodeURIComponent(id)}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }),
  labImportObservations: (id: string, payload: Record<string, unknown>) =>
    jsonFetch<{ session: LabSessionRecord }>(`/api/lab/sessions/${encodeURIComponent(id)}/import-observations`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  labDestroySession: (id: string) =>
    jsonFetch<{ session: LabSessionRecord }>(`/api/lab/sessions/${encodeURIComponent(id)}/destroy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }),
  labDeleteSession: (id: string) =>
    jsonFetch<{ deleted: boolean }>(`/api/lab/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  extIntelConfig: () => jsonFetch<Record<string, unknown>>("/api/ext-intel/config"),
  extIntelSaveConfig: (payload: Record<string, unknown>) =>
    jsonFetch<Record<string, unknown>>("/api/ext-intel/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  extIntelDeleteKey: (provider: "nvd" | "virustotal") =>
    jsonFetch<Record<string, unknown>>(`/api/ext-intel/config/key/${provider}`, { method: "DELETE" }),
  extIntelClearCache: () =>
    jsonFetch<{ cleared: boolean; removed: number }>("/api/ext-intel/cache", { method: "DELETE" }),
  extIntelHistory: () => jsonFetch<{ history: Array<Record<string, unknown>> }>("/api/ext-intel/history"),
  extIntelLookupOsv: (payload: { ecosystem: string; name: string; version?: string; forceRefresh?: boolean }) =>
    jsonFetch<Record<string, unknown>>("/api/ext-intel/lookup/osv", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  extIntelLookupNvd: (payload: { query?: string; cveId?: string; forceRefresh?: boolean }) =>
    jsonFetch<Record<string, unknown>>("/api/ext-intel/lookup/nvd", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  extIntelLookupVt: (payload: { sha256: string; approved: true; forceRefresh?: boolean }) =>
    jsonFetch<Record<string, unknown>>("/api/ext-intel/lookup/virustotal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  extIntelLookupPkg: (payload: { registry: "npm" | "maven" | "pypi"; name: string; forceRefresh?: boolean }) =>
    jsonFetch<Record<string, unknown>>("/api/ext-intel/lookup/package", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  extIntelAndroidDocs: (q: string) =>
    jsonFetch<{ items: Array<{ key: string; category: string; title: string; summary: string; securityNote: string; officialUrl: string; source: string }> }>(
      `/api/ext-intel/lookup/android-doc?q=${encodeURIComponent(q)}`
    ),
  reportUrl: (projectId: string, format: "markdown" | "json") =>
    apiUrl(`/api/projects/${encodeURIComponent(projectId)}/report?format=${format}`),
  history: () => jsonFetch<{ jobs: HistoryJobItem[] }>("/api/history"),
  reports: () => jsonFetch<{ reports: ProjectSummary[] }>("/api/reports"),
  stringsIntel: (q?: string, category?: string, isRegex = false, source?: string) => {
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (isRegex) params.set("regex", "1");
    if (category && category !== "all") params.set("category", category);
    if (source && source !== "all") params.set("source", source);
    const qs = params.toString();
    return jsonFetch<{
      items: Array<{
        id: string;
        category: string;
        value: string;
        masked: boolean;
        sourceType: string;
        sourceId: string;
        sourceName: string;
        projectId: string | null;
        fileLocation: string;
        offset: number | null;
        encoding: string;
        groupKey: string;
        relatedTerms: string[];
      }>;
      totalMatched: number;
      categoryCounts: Record<string, number>;
      groups: Array<{ groupKey: string; category: string; count: number; sources: string[]; sample: string }>;
      graph: {
        nodes: Array<{ id: string; label: string; kind: "source" | "domain" | "url" | "package" | "library" | "component"; count: number }>;
        edges: Array<{ from: string; to: string; label: string }>;
      };
      regexError: string | null;
      safetyNote: string;
    }>(`/api/intelligence/strings${qs ? `?${qs}` : ""}`);
  },
  permissionsIntel: () => jsonFetch<PermissionIntelligenceResponse>("/api/intelligence/permissions"),
  librariesIntel: () => jsonFetch<{ items: LibraryIntelligenceItem[] }>("/api/intelligence/libraries"),
  getProfile: () => jsonFetch<WorkspaceProfile>("/api/settings/profile"),
  saveProfile: (profile: WorkspaceProfile) =>
    jsonFetch<WorkspaceProfile>("/api/settings/profile", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(profile),
    }),
  authMe: () => jsonFetch<{ authenticated: boolean; user: UserProfile | null }>("/api/auth/me"),
  login: (email: string, password: string) =>
    jsonFetch<{ user: UserProfile; token: string }>("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    }),
  register: (email: string, password: string, displayName: string, organization?: string) =>
    jsonFetch<{ user: UserProfile; token: string }>("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, displayName, organization }),
    }),
  logout: () => jsonFetch<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  listApkAnalyses: () => jsonFetch<{ analyses: ApkAnalysisSummary[] }>("/api/apk/analyses"),
  getApkAnalysis: (id: string) => jsonFetch<ApkAnalysisDetail>(`/api/apk/analyses/${encodeURIComponent(id)}`),
  analyzeApkUpload: async (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return jsonFetch<{ project: { id: string; name: string }; result: ApkAnalysisDetail }>("/api/apk/analyze", {
      method: "POST",
      body: fd,
    });
  },
  analyzeApkLocal: (path: string, authorized = true) =>
    jsonFetch<{ project: { id: string; name: string }; result: ApkAnalysisDetail }>("/api/apk/analyze-local", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, authorized }),
    }),
  listStaticAnalyses: () => jsonFetch<{ analyses: StaticAnalysisSummary[] }>("/api/static/analyses"),
  getStaticAnalysis: (id: string) => jsonFetch<StaticAnalysisDetail>(`/api/static/analyses/${encodeURIComponent(id)}`),
  runStaticOnApk: (apkId: string) =>
    jsonFetch<StaticAnalysisDetail>(`/api/static/analyze-apk/${encodeURIComponent(apkId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }),
  listBinaryAnalyses: () => jsonFetch<{ analyses: BinaryAnalysisSummary[] }>("/api/binary/analyses"),
  getBinaryAnalysis: (id: string) => jsonFetch<BinaryAnalysisDetail>(`/api/binary/analyses/${encodeURIComponent(id)}`),
  getBinaryHex: (id: string, offset: number, length = 256) =>
    jsonFetch<HexWindowResponse>(`/api/binary/${encodeURIComponent(id)}/hex?offset=${offset}&length=${length}`),
  analyzeBinaryUpload: async (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return jsonFetch<BinaryAnalysisDetail>("/api/binary/analyze", { method: "POST", body: fd });
  },
  compareBinaries: (leftId: string, rightId: string) =>
    jsonFetch<BinaryCompareResult>("/api/binary/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ leftId, rightId }),
    }),
};
