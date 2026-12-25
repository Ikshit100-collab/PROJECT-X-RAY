import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Binary,
  BookOpen,
  Bot,
  CheckCircle2,
  ChevronRight,
  Copy,
  Download,
  FileCode2,
  FileSearch,
  FileText,
  FlaskConical,
  FolderOpen,
  GitCompare,
  Globe,
  HelpCircle,
  History,
  KeyRound,
  LayoutDashboard,
  Loader2,
  LogIn,
  Menu,
  Play,
  PlusCircle,
  Search,
  Send,
  Settings,
  ShieldAlert,
  Smartphone,
  Trash2,
  Upload,
  X,
  XCircle,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, apiUrl, getStoredToken, setStoredToken } from "./api";
import { CopilotChat } from "./components/CopilotChat";
import {
  CollapsibleSection,
  ProcessTreeView,
  SplitPane,
  TerminalOutput,
  type TerminalLogLine,
  type TreeNode,
} from "./components/WorkstationPrimitives";
import {
  EvidenceDrawer,
  formatBytes,
  MetricCard,
  SEV_COLORS,
  SEVERITY_STYLES,
  shortHash,
  StatusBadge,
  XRayLogo,
} from "./components/ui";
import { BinaryExplorerPage } from "./pages/BinaryExplorerPage";
import {
  ApkWorkspacePage,
  LibraryIntelligencePage,
  PermissionsPage,
} from "./pages/IntelligencePages";
import { StringIntelPage } from "./pages/StringIntelPage";
import { AuthPage } from "./pages/AuthPage";
import { LandingPage } from "./pages/LandingPage";
import {
  HistoryPage,
  SettingsPage,
} from "./pages/OperationsPages";
import { ReportsCentrePage } from "./pages/ReportsCentrePage";
import { CompareWorkspacePage } from "./pages/CompareWorkspacePage";
import { CopilotPage } from "./pages/CopilotPage";
import { ExternalIntelPage } from "./pages/ExternalIntelPage";
import { LabPage } from "./pages/LabPage";
import { SecurityAssessmentPage } from "./pages/SecurityAssessmentPage";
import { StaticAnalysisPage } from "./pages/StaticAnalysisPage";
import { VisualIntelligencePage } from "./pages/VisualIntelligencePage";
import type {
  CompareResult,
  DashboardOverview,
  EngineStatusResponse,
  EvidenceRecordSummary,
  ProjectDetail,
  ProjectSummary,
  UserProfile,
} from "./types";

type Route =
  | "landing"
  | "auth"
  | "dashboard"
  | "new"
  | "explorer"
  | "apk"
  | "static"
  | "permissions"
  | "binary"
  | "strings"
  | "libraries"
  | "security"
  | "visual"
  | "compare"
  | "copilot"
  | "lab"
  | "extintel"
  | "reports"
  | "history"
  | "settings";

type ProjectTab = "summary" | "jobs" | "findings" | "strings" | "evidence" | "unknowns" | "copilot";

const RERUNNABLE_TOOLS = [
  { id: "inspect_byte_entropy", label: "Entropy Profile" },
  { id: "inspect_file_strings", label: "Printable Strings" },
  { id: "audit_release_exposure", label: "Release Exposure Audit" },
  { id: "analyze_javascript_application", label: "JS / Electron Graph" },
  { id: "inspect_apk_signature", label: "APK Signature" },
  { id: "inspect_binary_hardening", label: "Binary Hardening" },
  { id: "inspect_pe_imports", label: "PE Imports" },
  { id: "inspect_managed_artifact", label: ".NET / Managed Metadata" },
  { id: "identify_native_toolchain", label: "Toolchain Fingerprint" },
];

export default function App() {
  const [route, setRoute] = useState<Route>("dashboard");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [currentUser, setCurrentUser] = useState<UserProfile | null>(null);
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [engine, setEngine] = useState<EngineStatusResponse | null>(null);
  const [engineLoading, setEngineLoading] = useState(false);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [projectDetail, setProjectDetail] = useState<ProjectDetail | null>(null);
  const [projectTab, setProjectTab] = useState<ProjectTab>("summary");
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Evidence drawer
  const [drawerEvidence, setDrawerEvidence] = useState<{
    summary: EvidenceRecordSummary;
    full: Record<string, unknown> | null;
  } | null>(null);
  const [drawerLoading, setDrawerLoading] = useState(false);

  // New investigation form
  const [scanMode, setScanMode] = useState<"upload" | "local">("upload");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [localPath, setLocalPath] = useState("");
  const [scanName, setScanName] = useState("");
  const [scanDesc, setScanDesc] = useState("");
  const [authorized, setAuthorized] = useState(true);
  const [scanBusy, setScanBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Explorer filters
  const [projectSearch, setProjectSearch] = useState("");
  const [stringFilter, setStringFilter] = useState("");
  const [selectedRerunTool, setSelectedRerunTool] = useState(RERUNNABLE_TOOLS[0].id);

  // Compare state
  const [compareLeft, setCompareLeft] = useState("");
  const [compareRight, setCompareRight] = useState("");
  const [compareResult, setCompareResult] = useState<CompareResult | null>(null);
  const [compareBusy, setCompareBusy] = useState(false);

  // Copilot drawer state
  const [copilotDrawerOpen, setCopilotDrawerOpen] = useState(false);

  const showToast = useCallback((kind: "ok" | "err", text: string) => {
    setToast({ kind, text });
    setTimeout(() => setToast((t) => (t?.text === text ? null : t)), 4000);
  }, []);

  const refreshData = useCallback(async () => {
    try {
      const [ov, pr] = await Promise.all([api.overview(), api.listProjects()]);
      setOverview(ov);
      setProjects(pr.projects);
    } catch {
      // Backend may still be warming up
    }
  }, []);

  const loadEngine = useCallback(
    async (force = false) => {
      setEngineLoading(true);
      try {
        setEngine(await api.engineStatus(force));
      } catch (err) {
        showToast("err", err instanceof Error ? err.message : "Failed to query REA engine.");
      } finally {
        setEngineLoading(false);
      }
    },
    [showToast]
  );

  const loadProject = useCallback(
    async (id: string) => {
      try {
        setProjectDetail(await api.getProject(id));
      } catch (err) {
        showToast("err", err instanceof Error ? err.message : "Failed to load project.");
      }
    },
    [showToast]
  );

  const openEvidence = useCallback(
    async (evidenceId: string) => {
      setDrawerLoading(true);
      try {
        setDrawerEvidence(await api.getEvidence(evidenceId));
      } catch (err) {
        showToast("err", err instanceof Error ? err.message : "Evidence not found.");
      } finally {
        setDrawerLoading(false);
      }
    },
    [showToast]
  );

  useEffect(() => {
    void refreshData();
    void loadEngine(false);
    if (getStoredToken()) {
      void api.authMe().then((res) => {
        if (res.authenticated && res.user) setCurrentUser(res.user);
      }).catch(() => {});
    }
  }, [refreshData, loadEngine]);

  useEffect(() => {
    if (selectedProjectId) void loadProject(selectedProjectId);
  }, [selectedProjectId, loadProject]);

  useEffect(() => {
    const es = new EventSource(apiUrl("/api/events"));
    es.addEventListener("connected", () => setSseConnected(true));
    const onUpdate = () => {
      void refreshData();
      if (selectedProjectId) void loadProject(selectedProjectId);
    };
    es.addEventListener("job", onUpdate);
    es.addEventListener("evidence", onUpdate);
    es.addEventListener("finding", onUpdate);
    es.addEventListener("unknown", onUpdate);
    es.onerror = () => setSseConnected(false);
    return () => es.close();
  }, [refreshData, loadProject, selectedProjectId]);

  const navigate = (next: Route) => {
    setRoute(next);
    setMobileNavOpen(false);
    if (next === "explorer" && !selectedProjectId && projects[0]) {
      setSelectedProjectId(projects[0].id);
    }
  };

  const openProject = (id: string) => {
    setSelectedProjectId(id);
    setProjectTab("summary");
    setRoute("explorer");
    setMobileNavOpen(false);
  };

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authorized) {
      showToast("err", "Confirm you own or are authorized to analyze this target.");
      return;
    }
    setScanBusy(true);
    try {
      if (scanMode === "upload") {
        if (!uploadFile) {
          showToast("err", "Select a file to upload.");
          setScanBusy(false);
          return;
        }
        const res = await api.uploadScan(uploadFile, scanName || uploadFile.name, scanDesc);
        showToast("ok", `Queued ${res.jobs.length} REA analysis jobs for ${res.project.name}.`);
        setUploadFile(null);
        setScanName("");
        setScanDesc("");
        await refreshData();
        setSelectedProjectId(res.project.id);
        setProjectTab("jobs");
        setRoute("explorer");
      } else {
        if (!localPath.trim()) {
          showToast("err", "Enter an absolute local file or directory path.");
          setScanBusy(false);
          return;
        }
        const res = await api.localScan(localPath.trim(), scanName, scanDesc, true);
        showToast("ok", `Queued ${res.jobs.length} REA analysis jobs for ${res.project.name}.`);
        setLocalPath("");
        setScanName("");
        setScanDesc("");
        await refreshData();
        setSelectedProjectId(res.project.id);
        setProjectTab("jobs");
        setRoute("explorer");
      }
    } catch (err) {
      showToast("err", err instanceof Error ? err.message : "Failed to start scan.");
    } finally {
      setScanBusy(false);
    }
  };

  const handleDeleteProject = async (id: string, name: string) => {
    if (!window.confirm(`Delete "${name}" and all indexed Evidence records?`)) return;
    try {
      await api.deleteProject(id);
      if (selectedProjectId === id) {
        setSelectedProjectId(null);
        setProjectDetail(null);
      }
      await refreshData();
      showToast("ok", `Deleted "${name}".`);
    } catch (err) {
      showToast("err", err instanceof Error ? err.message : "Delete failed.");
    }
  };

  const handleRerunTool = async () => {
    if (!projectDetail?.artifacts[0]) return;
    try {
      await api.runTool(projectDetail.project.id, projectDetail.artifacts[0].id, selectedRerunTool);
      showToast("ok", `Queued ${selectedRerunTool}.`);
      await loadProject(projectDetail.project.id);
    } catch (err) {
      showToast("err", err instanceof Error ? err.message : "Failed to queue tool.");
    }
  };

  const handleUpdateUnknown = async (id: string, status: "open" | "resolved" | "accepted") => {
    try {
      await api.updateUnknown(id, status);
      if (selectedProjectId) await loadProject(selectedProjectId);
    } catch (err) {
      showToast("err", err instanceof Error ? err.message : "Update failed.");
    }
  };

  const handleCompare = async () => {
    if (!compareLeft || !compareRight) {
      showToast("err", "Choose two projects to compare.");
      return;
    }
    setCompareBusy(true);
    try {
      setCompareResult(await api.compare(compareLeft, compareRight));
    } catch (err) {
      showToast("err", err instanceof Error ? err.message : "Comparison failed.");
    } finally {
      setCompareBusy(false);
    }
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // Ignore
    }
    setStoredToken(null);
    setCurrentUser(null);
    showToast("ok", "Signed out of operator session.");
  };

  const filteredProjects = useMemo(
    () =>
      projects.filter(
        (p) =>
          p.name.toLowerCase().includes(projectSearch.toLowerCase()) ||
          p.targetType.toLowerCase().includes(projectSearch.toLowerCase()) ||
          (p.primarySha256 ?? "").toLowerCase().includes(projectSearch.toLowerCase())
      ),
    [projects, projectSearch]
  );

  const entropyEvidence = useMemo(
    () => projectDetail?.evidence.find((e) => e.operation === "inspect_byte_entropy") ?? null,
    [projectDetail]
  );
  const entropyBlocks = useMemo(() => {
    const blocks = entropyEvidence?.summary?.blocks;
    if (!Array.isArray(blocks)) return [];
    return (blocks as Array<{ offset: number; length: number; entropy: number }>).map((b, i) => ({
      name: `#${i + 1}`,
      offset: b.offset,
      entropy: Number(b.entropy ?? 0),
    }));
  }, [entropyEvidence]);

  const stringsEvidence = useMemo(
    () => projectDetail?.evidence.find((e) => e.operation === "inspect_file_strings") ?? null,
    [projectDetail]
  );
  const extractedStrings = useMemo(() => {
    const raw = stringsEvidence?.summary?.sample_strings;
    if (!Array.isArray(raw)) return [];
    return (raw as Array<{ offset: number; byte_length: number; encoding: string; value: string }>).filter(
      (s) => !stringFilter || String(s.value ?? "").toLowerCase().includes(stringFilter.toLowerCase())
    );
  }, [stringsEvidence, stringFilter]);

  const jsEvidence = useMemo(
    () =>
      projectDetail?.evidence.find(
        (e) => e.operation === "analyze_javascript_application" || e.operation === "inspect_analysis_view"
      ) ?? null,
    [projectDetail]
  );
  const jsStats = useMemo(() => {
    const s = jsEvidence?.summary?.summary as Record<string, unknown> | undefined;
    return (s?.statistics ?? null) as Record<string, unknown> | null;
  }, [jsEvidence]);

  const terminalLines: TerminalLogLine[] = useMemo(() => {
    const out: TerminalLogLine[] = [];
    out.push({
      level: engine?.connected ? "ok" : "warn",
      source: "rea-core",
      message: engine?.connected
        ? `connected v${engine.serverVersion ?? "7.2.0"} (${engine.toolTotals.availableNow}/${engine.toolTotals.total} tools ready)`
        : "connecting to local REA MCP server…",
    });
    out.push({
      level: "ev",
      source: "safety",
      message: "static-only analysis mode · host execution FORBIDDEN · outbound target contact disabled",
    });
    for (const j of (overview?.recentJobs ?? []).slice(0, 7)) {
      out.push({
        ts: j.createdAt.slice(11, 19),
        level: j.status === "failed" ? "err" : j.status === "completed" ? "ok" : "info",
        source: j.toolName,
        message: `${j.status}${j.durationMs !== null ? ` (${j.durationMs}ms)` : ""}${j.evidenceId ? ` -> ${j.evidenceId.slice(0, 18)}…` : ""}`,
      });
    }
    return out;
  }, [engine, overview]);

  const artifactTreeRoots: TreeNode[] = useMemo(() => {
    if (!projectDetail) return [];
    return [
      {
        id: "root",
        label: projectDetail.project.name,
        meta: projectDetail.project.targetType.toUpperCase(),
        tone: "cyan",
        children: [
          {
            id: "artifacts",
            label: `Artifacts (${projectDetail.artifacts.length})`,
            tone: "green",
            children: projectDetail.artifacts.map((a) => ({
              id: a.id,
              label: a.name,
              meta: formatBytes(a.sizeBytes),
              tone: "cyan",
            })),
          },
          {
            id: "jobs",
            label: `Jobs (${projectDetail.jobs.length})`,
            tone: "cyan",
            onClick: () => setProjectTab("jobs"),
            children: projectDetail.jobs.slice(0, 8).map((j) => ({
              id: j.id,
              label: j.toolName,
              meta: j.status,
              tone: j.status === "completed" ? "green" : j.status === "failed" ? "red" : "amber",
              onClick: () => (j.evidenceId ? void openEvidence(j.evidenceId) : setProjectTab("jobs")),
            })),
          },
          {
            id: "evidence",
            label: `Evidence Ledger (${projectDetail.evidence.length})`,
            tone: "green",
            onClick: () => setProjectTab("evidence"),
            children: projectDetail.evidence.slice(0, 8).map((ev) => ({
              id: ev.evidenceId,
              label: ev.operation,
              meta: ev.evidenceId.slice(0, 12),
              tone: "green",
              onClick: () => void openEvidence(ev.evidenceId),
            })),
          },
          {
            id: "findings",
            label: `Findings (${projectDetail.findings.length})`,
            tone: projectDetail.findings.length > 0 ? "red" : "slate",
            onClick: () => setProjectTab("findings"),
            children: projectDetail.findings.slice(0, 6).map((f) => ({
              id: f.id,
              label: f.title,
              meta: f.severity.toUpperCase(),
              tone: f.severity === "critical" || f.severity === "high" ? "red" : "amber",
              onClick: () => void openEvidence(f.evidenceId),
            })),
          },
          {
            id: "unknowns",
            label: `Open Unknowns (${projectDetail.unknowns.filter((u) => u.status === "open").length})`,
            tone: "amber",
            onClick: () => setProjectTab("unknowns"),
          },
        ],
      },
    ];
  }, [projectDetail, openEvidence]);

  // Full-screen standalone pages (Landing & Auth)
  if (route === "landing") {
    return (
      <LandingPage
        engine={engine}
        onEnterLab={() => navigate("dashboard")}
        onOpenAuth={() => navigate("auth")}
      />
    );
  }

  if (route === "auth") {
    return (
      <AuthPage
        onAuthenticated={(user) => {
          setCurrentUser(user);
          showToast("ok", `Welcome back, ${user.displayName}.`);
          navigate("dashboard");
        }}
        onContinueLocal={() => navigate("dashboard")}
        onBack={() => navigate("landing")}
      />
    );
  }

  const sidebarItems: Array<{ id: Route; label: string; icon: React.ComponentType<{ className?: string }>; badge?: number }> = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "new", label: "New Investigation", icon: PlusCircle },
    { id: "apk", label: "APK Intelligence", icon: Smartphone },
    { id: "static", label: "Static Analysis", icon: ShieldAlert },
    { id: "binary", label: "Binary Explorer", icon: Binary },
    { id: "strings", label: "String Analysis", icon: FileCode2 },
    { id: "libraries", label: "Library Intelligence", icon: BookOpen },
    { id: "security", label: "Security Audit", icon: ShieldAlert },
    { id: "visual", label: "Visual Intel", icon: Activity },
    { id: "compare", label: "Comparisons", icon: GitCompare },
    { id: "copilot", label: "X-RAY COPILOT", icon: Bot },
    { id: "lab", label: "X-RAY LAB", icon: FlaskConical },
    { id: "extintel", label: "External Intel", icon: Globe },
    { id: "reports", label: "Reports", icon: FileText },
    { id: "history", label: "History", icon: History },
    { id: "settings", label: "Settings", icon: Settings },
  ];

  const isActiveRoute = (id: Route) => {
    if (route === id) return true;
    if (id === "apk" && route === "permissions") return true;
    if (id === "dashboard" && route === "explorer") return false;
    return false;
  };

  const navGroups: Array<{ heading: string; ids: Route[] }> = [
    { heading: "Command", ids: ["dashboard", "new", "copilot", "lab"] },
    { heading: "Analysis", ids: ["apk", "static", "binary", "strings", "libraries"] },
    { heading: "Intelligence", ids: ["security", "visual", "compare", "extintel"] },
    { heading: "Operations", ids: ["reports", "history", "settings"] },
  ];

  return (
    <div className="flex min-h-screen bg-[#080b10] text-slate-100">
      {/* Toast */}
      {toast && (
        <div
          className={`fixed right-5 top-14 z-50 flex items-center gap-2 rounded-md border px-3.5 py-2.5 font-mono text-[11px] font-medium shadow-2xl backdrop-blur-md ${
            toast.kind === "ok"
              ? "border-[#00e87b]/40 bg-[#071813]/95 text-[#9ffad0]"
              : "border-rose-500/40 bg-rose-950/95 text-rose-200"
          }`}
        >
          {toast.kind === "ok" ? <CheckCircle2 className="h-3.5 w-3.5 text-[#00e87b]" /> : <XCircle className="h-3.5 w-3.5 text-rose-400" />}
          {toast.text}
        </div>
      )}

      {/* Mobile backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/75 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Deep Navy Workstation Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-slate-700/35 bg-[#0a1019] px-2.5 py-3.5 transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileNavOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <button onClick={() => navigate("landing")} className="px-1.5 text-left" title="View Landing Page">
          <XRayLogo />
        </button>

        <nav className="mt-5 flex-1 space-y-3.5 overflow-y-auto pr-0.5">
          {navGroups.map((group) => (
            <div key={group.heading}>
              <div className="mb-1 px-2 font-mono text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-500">
                {group.heading}
              </div>
              <div className="space-y-0.5">
                {group.ids.map((id) => {
                  const item = sidebarItems.find((s) => s.id === id);
                  if (!item) return null;
                  const Icon = item.icon;
                  const active = isActiveRoute(item.id);
                  return (
                    <button
                      key={item.id}
                      onClick={() => navigate(item.id)}
                      className={`group flex w-full items-center gap-2 rounded-md border px-2.5 py-1.5 text-[12px] font-medium transition ${
                        active
                          ? "border-cyan-400/35 bg-gradient-to-r from-cyan-500/14 to-[#00e87b]/10 text-cyan-200 shadow-[inset_2px_0_0_#22d3ee]"
                          : "border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-100"
                      }`}
                    >
                      <Icon className={`h-3.5 w-3.5 shrink-0 ${active ? "text-[#22d3ee]" : "text-slate-500 group-hover:text-slate-300"}`} />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Bottom quick links & Engine pill */}
        <div className="mt-2.5 space-y-2 border-t border-slate-700/35 pt-2.5">
          <div className="flex gap-1">
            <button
              onClick={() => navigate("permissions")}
              className={`flex flex-1 items-center justify-center gap-1 rounded border py-1 font-mono text-[9.5px] uppercase transition ${
                route === "permissions"
                  ? "border-cyan-400/40 bg-cyan-500/12 text-cyan-200"
                  : "border-slate-700/50 bg-[#0d1420] text-slate-400 hover:text-slate-100"
              }`}
            >
              <KeyRound className="h-3 w-3" />
              Perms
            </button>
            <button
              onClick={() => navigate("explorer")}
              className={`flex flex-1 items-center justify-center gap-1 rounded border py-1 font-mono text-[9.5px] uppercase transition ${
                route === "explorer"
                  ? "border-cyan-400/40 bg-cyan-500/12 text-cyan-200"
                  : "border-slate-700/50 bg-[#0d1420] text-slate-400 hover:text-slate-100"
              }`}
            >
              <FolderOpen className="h-3 w-3" />
              Files
            </button>
          </div>

          <div className="rounded-md border border-slate-700/45 bg-[#080d16] p-2.5 font-mono text-[9.5px]">
            <div className="flex items-center justify-between">
              <span className="uppercase tracking-wider text-slate-400">REA Engine</span>
              <span className={`inline-flex items-center gap-1 ${engine?.connected ? "text-[#00e87b]" : "text-amber-400"}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${engine?.connected ? "bg-[#00e87b] ws-pulse" : "bg-amber-400"}`} />
                {engine?.connected ? "ONLINE" : "SYNC"}
              </span>
            </div>
            <div className="mt-1 flex justify-between text-slate-500">
              <span>v{engine?.serverVersion ?? "7.2.0"}</span>
              <span className="text-cyan-300">
                {engine ? `${engine.toolTotals.availableNow}/${engine.toolTotals.total} ready` : "—"}
              </span>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top ARGUS/ANY.RUN Telemetry Header */}
        <header className="sticky top-0 z-20 flex items-center justify-between border-b border-slate-700/40 bg-[#0a1019]/92 px-4 py-2 backdrop-blur-md">
          <div className="flex min-w-0 items-center gap-3">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="rounded border border-slate-700/60 p-1 text-slate-300 lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="hidden items-center gap-2 font-mono text-[10.5px] uppercase tracking-[0.14em] text-slate-400 sm:flex">
              <span>xray://</span>
              <span className="font-semibold text-cyan-300">{route}</span>
              <span className="text-slate-700">|</span>
              <span className="rounded border border-[#00e87b]/25 bg-[#00e87b]/10 px-1.5 py-0.5 text-[9px] text-[#66f5b0]">
                STATIC-ONLY
              </span>
              <span className="hidden rounded border border-rose-500/25 bg-rose-500/10 px-1.5 py-0.5 text-[9px] text-rose-300 md:inline">
                HOST EXEC: OFF
              </span>
              <span className={`hidden items-center gap-1 text-[9px] xl:inline-flex ${sseConnected ? "text-[#00e87b]" : "text-slate-500"}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${sseConnected ? "bg-[#00e87b] ws-pulse" : "bg-slate-600"}`} />
                {sseConnected ? "SSE LIVE" : "SYNCING"}
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {route !== "copilot" && (
              <button
                onClick={() => setCopilotDrawerOpen(true)}
                className="inline-flex items-center gap-1.5 rounded border border-[#00e87b]/35 bg-[#00e87b]/10 px-2.5 py-1 font-mono text-[10.5px] font-medium text-[#7ef7be] transition hover:bg-[#00e87b]/18"
              >
                <Bot className="h-3.5 w-3.5 text-[#00e87b]" />
                <span className="hidden sm:inline">COPILOT</span>
              </button>
            )}
            <button
              onClick={() => navigate("landing")}
              className="rounded border border-slate-700/50 px-2 py-1 font-mono text-[9.5px] uppercase text-slate-400 transition hover:border-cyan-400/35 hover:text-slate-100"
            >
              Landing
            </button>
            <button
              onClick={() => navigate(currentUser ? "settings" : "auth")}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700/60 bg-[#0d1420] px-2.5 py-1 font-mono text-[10.5px] text-slate-200 transition hover:border-cyan-400/40"
            >
              <LogIn className="h-3 w-3 text-cyan-400" />
              {currentUser ? currentUser.displayName : "Sign In"}
            </button>
          </div>
        </header>

        {/* Scrollable Page Content */}
        <main className="xray-grid-bg flex-1 overflow-y-auto px-4 py-5 sm:px-6">
          {/* =========== DASHBOARD =========== */}
          {route === "dashboard" && (
            <div className="mx-auto max-w-[1440px] space-y-4 xray-enter">
              <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700/35 pb-3">
                <div>
                  <div className="font-mono text-[9.5px] uppercase tracking-[0.2em] text-cyan-400">
                    Command Center // Telemetry Overview
                  </div>
                  <h1 className="mt-0.5 font-display text-xl font-bold text-slate-50">
                    Malware & Application Intelligence Workstation
                  </h1>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => navigate("lab")}
                    className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 font-mono text-[10.5px] text-amber-200 hover:bg-amber-500/20"
                  >
                    <FlaskConical className="h-3.5 w-3.5" />
                    X-RAY LAB
                  </button>
                  <button
                    onClick={() => navigate("new")}
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#00e87b] px-3.5 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#04110b] transition hover:bg-[#33f096]"
                  >
                    <PlusCircle className="h-3.5 w-3.5" />
                    Submit Target
                  </button>
                </div>
              </header>

              {/* Compact Data-Dense KPI Strip */}
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                <MetricCard
                  label="Analyzed Files"
                  value={overview?.totals.artifacts ?? 0}
                  sub={`${overview?.totals.projects ?? 0} investigations`}
                  icon={<FileSearch className="h-3.5 w-3.5" />}
                  tone="cyan"
                />
                <MetricCard
                  label="Threat Findings"
                  value={overview?.totals.highFindings ?? 0}
                  sub={`${overview?.totals.findings ?? 0} total findings`}
                  icon={<ShieldAlert className="h-3.5 w-3.5" />}
                  tone={overview?.totals.highFindings ? "danger" : "neutral"}
                />
                <MetricCard
                  label="Evidence Ledger"
                  value={overview?.totals.evidence ?? 0}
                  sub={`${overview?.totals.jobs ?? 0} jobs`}
                  icon={<Activity className="h-3.5 w-3.5" />}
                  tone="accent"
                />
                <MetricCard
                  label="Active Jobs"
                  value={overview?.totals.runningJobs ?? 0}
                  sub={sseConnected ? "SSE stream live" : "Polling"}
                  icon={<Play className="h-3.5 w-3.5" />}
                  tone="cyan"
                />
                <MetricCard
                  label="Open Unknowns"
                  value={overview?.totals.openUnknowns ?? 0}
                  sub="Explicit gaps"
                  icon={<HelpCircle className="h-3.5 w-3.5" />}
                  tone={overview?.totals.openUnknowns ? "warn" : "neutral"}
                />
              </div>

              {/* Lab7 / ANY.RUN Quick File Submission Bar + Shortcuts */}
              <div className="grid gap-3 lg:grid-cols-[1.25fr_1fr]">
                <button
                  onClick={() => navigate("new")}
                  className="ws-corner xray-card xray-card-hover flex items-center justify-between gap-4 rounded-lg border-dashed px-5 py-4 text-left"
                >
                  <div className="flex items-center gap-3.5">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-cyan-400/35 bg-cyan-500/10 text-cyan-300">
                      <Upload className="h-5 w-5" />
                    </div>
                    <div>
                      <div className="font-mono text-xs font-semibold uppercase tracking-wide text-slate-100">
                        Offline Artifact Submission Console
                      </div>
                      <div className="mt-0.5 font-mono text-[10.5px] text-slate-400">
                        .apk · .dex · .elf · .exe/.dll · Mach-O · .js · .asar · .har · .wasm — never executed
                      </div>
                    </div>
                  </div>
                  <span className="shrink-0 rounded border border-[#00e87b]/35 bg-[#00e87b]/12 px-2.5 py-1 font-mono text-[10px] font-semibold uppercase text-[#7ef7be]">
                    Launch
                  </span>
                </button>

                <div className="grid grid-cols-2 gap-2">
                  {[
                    { label: "APK Intel", desc: "AXML & certs", icon: Smartphone, target: "apk" as Route },
                    { label: "Binary Lab", desc: "Hex & symbols", icon: Binary, target: "binary" as Route },
                    { label: "String IOCs", desc: "Regex & graph", icon: FileCode2, target: "strings" as Route },
                    { label: "Compare Diff", desc: "16-dim diff", icon: GitCompare, target: "compare" as Route },
                  ].map((s) => {
                    const Icon = s.icon;
                    return (
                      <button
                        key={s.label}
                        onClick={() => navigate(s.target)}
                        className="xray-card xray-card-hover flex items-center gap-2.5 rounded-lg px-3 py-2.5 text-left"
                      >
                        <Icon className="h-4 w-4 shrink-0 text-cyan-400" />
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] font-semibold text-slate-100">{s.label}</div>
                          <div className="truncate font-mono text-[9.5px] text-slate-500">{s.desc}</div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Data-Dense Charts */}
              <div className="grid gap-3 lg:grid-cols-2">
                <CollapsibleSection title="Threat Findings Distribution" badge={overview?.findingsBySeverity.length ?? 0} accent="red">
                  <div className="h-48">
                    {overview && overview.findingsBySeverity.length > 0 ? (
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={overview.findingsBySeverity}>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.08)" />
                          <XAxis dataKey="severity" stroke="#64748b" fontSize={10} />
                          <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
                          <Tooltip contentStyle={{ backgroundColor: "#0a1019", border: "1px solid rgba(34,211,238,0.25)", borderRadius: 6, fontSize: 11 }} />
                          <Bar dataKey="count" radius={[3, 3, 0, 0]}>
                            {overview.findingsBySeverity.map((entry) => (
                              <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || "#00e87b"} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    ) : (
                      <div className="flex h-full items-center justify-center rounded border border-dashed border-slate-700/60 font-mono text-[11px] text-slate-500">
                        NO RISK FINDINGS RECORDED YET
                      </div>
                    )}
                  </div>
                </CollapsibleSection>

                <CollapsibleSection title="Analyzed Artifacts by Type" badge={overview?.artifactsByKind.length ?? 0} accent="cyan">
                  <div className="h-48">
                    {overview && overview.artifactsByKind.length > 0 ? (
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={overview.artifactsByKind}>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.08)" />
                          <XAxis dataKey="kind" stroke="#64748b" fontSize={10} />
                          <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
                          <Tooltip contentStyle={{ backgroundColor: "#0a1019", border: "1px solid rgba(34,211,238,0.25)", borderRadius: 6, fontSize: 11 }} />
                          <Bar dataKey="count" fill="#22d3ee" radius={[3, 3, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    ) : (
                      <div className="flex h-full items-center justify-center rounded border border-dashed border-slate-700/60 font-mono text-[11px] text-slate-500">
                        UPLOAD TARGET TO POPULATE DISTRIBUTION
                      </div>
                    )}
                  </div>
                </CollapsibleSection>
              </div>

              {/* Active Investigations + Recent History Table */}
              <div className="grid gap-3 lg:grid-cols-2">
                <CollapsibleSection
                  title="Active Investigations"
                  badge={overview?.recentProjects.length ?? 0}
                  accent="green"
                  rightSlot={
                    <button onClick={() => navigate("explorer")} className="font-mono text-[9.5px] uppercase text-cyan-400 hover:underline">
                      Explorer →
                    </button>
                  }
                >
                  <div className="space-y-1.5">
                    {overview?.recentProjects.length ? (
                      overview.recentProjects.map((p) => (
                        <button
                          key={p.id}
                          onClick={() => openProject(p.id)}
                          className="flex w-full items-center justify-between rounded border border-slate-700/35 bg-[#080d16] px-3 py-2 text-left transition hover:border-cyan-400/40"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono text-[11.5px] font-semibold text-slate-100">{p.name}</div>
                            <div className="mt-0.5 flex items-center gap-2 font-mono text-[9.5px] text-slate-500">
                              <span className="uppercase text-cyan-400">{p.targetType}</span>
                              <span>{shortHash(p.primarySha256)}</span>
                              <span className="text-[#66f5b0]">{p.evidenceCount} ev</span>
                              <span className={p.findingCount > 0 ? "text-rose-400" : "text-slate-500"}>{p.findingCount} fnd</span>
                            </div>
                          </div>
                          <ChevronRight className="h-3.5 w-3.5 text-slate-600" />
                        </button>
                      ))
                    ) : (
                      <div className="py-6 text-center font-mono text-[11px] text-slate-500">No investigations recorded.</div>
                    )}
                  </div>
                </CollapsibleSection>

                <CollapsibleSection
                  title="Recent Analysis History"
                  badge={overview?.recentJobs.length ?? 0}
                  accent="cyan"
                  rightSlot={
                    <button onClick={() => navigate("history")} className="font-mono text-[9.5px] uppercase text-cyan-400 hover:underline">
                      Full Log →
                    </button>
                  }
                >
                  <div className="space-y-1.5">
                    {overview?.recentJobs.length ? (
                      overview.recentJobs.slice(0, 6).map((j) => (
                        <div
                          key={j.id}
                          className="flex items-center justify-between rounded border border-slate-700/35 bg-[#080d16] px-3 py-1.5 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono text-[11px] text-slate-200">{j.toolName}</div>
                            <div className="font-mono text-[9.5px] text-slate-500">
                              {j.durationMs !== null ? `${j.durationMs} ms` : j.stage}
                            </div>
                          </div>
                          <StatusBadge status={j.status} />
                        </div>
                      ))
                    ) : (
                      <div className="py-6 text-center font-mono text-[11px] text-slate-500">No recent jobs logged.</div>
                    )}
                  </div>
                </CollapsibleSection>
              </div>

              {/* Radare2 / Lab7 Terminal Telemetry Console */}
              <TerminalOutput title="xray://workstation/live-telemetry" lines={terminalLines} maxHeight="max-h-44" />
            </div>
          )}

          {/* =========== NEW INVESTIGATION =========== */}
          {route === "new" && (
            <div className="mx-auto max-w-3xl space-y-6 xray-enter">
              <div>
                <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00e87b]">
                  Target Intake
                </div>
                <h1 className="mt-1 font-display text-2xl font-bold text-zinc-50">
                  New Investigation
                </h1>
                <p className="mt-1 text-sm text-zinc-400">
                  Upload any file or scan an authorized local directory. REA selects the right offline static analyzers automatically.
                </p>
              </div>

              <form onSubmit={handleStartScan} className="xray-card space-y-5 rounded-2xl p-6">
                <div className="inline-flex rounded-lg border border-white/8 bg-[#060809] p-1">
                  <button
                    type="button"
                    onClick={() => setScanMode("upload")}
                    className={`rounded-md px-4 py-1.5 text-xs font-medium transition ${
                      scanMode === "upload" ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    Upload Artifact
                  </button>
                  <button
                    type="button"
                    onClick={() => setScanMode("local")}
                    className={`rounded-md px-4 py-1.5 text-xs font-medium transition ${
                      scanMode === "local" ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    Local Path / Folder
                  </button>
                </div>

                {scanMode === "upload" ? (
                  <div
                    onClick={() => fileInputRef.current?.click()}
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={(e) => {
                      e.preventDefault();
                      const f = e.dataTransfer.files[0];
                      if (f) {
                        setUploadFile(f);
                        if (!scanName) setScanName(f.name);
                      }
                    }}
                    className="cursor-pointer rounded-xl border-2 border-dashed border-zinc-700/80 bg-[#060809] px-6 py-10 text-center transition hover:border-[#00e87b]/50 hover:bg-[#00e87b]/[0.03]"
                  >
                    <input
                      ref={fileInputRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (f) {
                          setUploadFile(f);
                          if (!scanName) setScanName(f.name);
                        }
                      }}
                    />
                    <Upload className="mx-auto h-7 w-7 text-[#00e87b]" />
                    <div className="mt-3 text-sm font-medium text-zinc-200">
                      {uploadFile ? uploadFile.name : "Drop artifact here or click to browse"}
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-zinc-500">
                      {uploadFile
                        ? formatBytes(uploadFile.size)
                        : ".apk · .asar · .exe · .dll · ELF · .js · .har · .wasm · .zip"}
                    </div>
                  </div>
                ) : (
                  <div>
                    <label className="block font-mono text-[10px] uppercase text-zinc-400">
                      Absolute File or Directory Path
                    </label>
                    <input
                      value={localPath}
                      onChange={(e) => setLocalPath(e.target.value)}
                      placeholder="C:\path\to\target.apk  or  C:\path\to\js-app"
                      className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3.5 py-2.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
                    />
                  </div>
                )}

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label className="block font-mono text-[10px] uppercase text-zinc-400">Investigation Name</label>
                    <input
                      value={scanName}
                      onChange={(e) => setScanName(e.target.value)}
                      placeholder="e.g. Mobile App Release v2.4"
                      className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3.5 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block font-mono text-[10px] uppercase text-zinc-400">Notes (optional)</label>
                    <input
                      value={scanDesc}
                      onChange={(e) => setScanDesc(e.target.value)}
                      placeholder="Scope or build identifier"
                      className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3.5 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
                    />
                  </div>
                </div>

                <label className="flex items-start gap-2.5 rounded-lg border border-white/8 bg-zinc-900/50 p-3 text-xs text-zinc-300">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={(e) => setAuthorized(e.target.checked)}
                    className="mt-0.5 accent-[#00e87b]"
                  />
                  <span>
                    I confirm I own or am legally authorized to inspect this target. All analysis executes offline without running target code.
                  </span>
                </label>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={scanBusy}
                    className="inline-flex items-center gap-2 rounded-lg bg-[#00e87b] px-5 py-2.5 text-sm font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:opacity-50"
                  >
                    {scanBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                    {scanBusy ? "Queueing..." : "Launch Analysis"}
                  </button>
                </div>
              </form>
            </div>
          )}

          {/* =========== FILE INTELLIGENCE EXPLORER (RESIZABLE SPLIT WORKSTATION) =========== */}
          {route === "explorer" && (
            <div className="mx-auto max-w-[1440px] xray-enter">
              <SplitPane
                defaultLeftPct={23}
                minLeftPct={16}
                maxLeftPct={42}
                left={
                  <div className="xray-card flex max-h-[calc(100vh-7.5rem)] flex-col rounded-lg p-3">
                    <div className="mb-2 flex items-center justify-between font-mono text-[9.5px] uppercase tracking-wider text-slate-400">
                      <span>Targets ({filteredProjects.length})</span>
                      <button onClick={() => navigate("new")} className="text-cyan-400 hover:underline">+ New</button>
                    </div>
                    <div className="relative">
                      <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
                      <input
                        value={projectSearch}
                        onChange={(e) => setProjectSearch(e.target.value)}
                        placeholder="Filter name / SHA-256…"
                        className="w-full rounded border border-slate-700/50 bg-[#080d16] py-1.5 pl-8 pr-2.5 font-mono text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none"
                      />
                    </div>
                    <div className="mt-2.5 flex-1 space-y-1 overflow-y-auto pr-1">
                      {filteredProjects.map((p) => (
                        <button
                          key={p.id}
                          onClick={() => setSelectedProjectId(p.id)}
                          className={`w-full rounded border p-2 text-left transition ${
                            selectedProjectId === p.id
                              ? "border-cyan-400/45 bg-cyan-500/10"
                              : "border-transparent bg-[#080d16] hover:border-slate-700/60"
                          }`}
                        >
                          <div className="truncate font-mono text-[11px] font-semibold text-slate-100">{p.name}</div>
                          <div className="mt-0.5 flex items-center gap-2 font-mono text-[9.5px] text-slate-500">
                            <span className="uppercase text-cyan-400">{p.targetType}</span>
                            <span className="text-[#66f5b0]">{p.evidenceCount} ev</span>
                            <span className={p.findingCount > 0 ? "text-rose-400" : "text-slate-500"}>{p.findingCount} fnd</span>
                          </div>
                        </button>
                      ))}
                    </div>
                  </div>
                }
                right={
                <div className="min-w-0 space-y-3.5">
                  {!projectDetail ? (
                    <div className="xray-card flex h-72 flex-col items-center justify-center rounded-xl text-center">
                      <FileSearch className="h-9 w-9 text-zinc-600" />
                      <p className="mt-3 text-sm text-zinc-400">Select an investigation or start a new scan.</p>
                    </div>
                  ) : (
                    <>
                      <div className="xray-card rounded-xl p-5">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <h1 className="truncate font-display text-xl font-bold text-zinc-50">{projectDetail.project.name}</h1>
                              <span className="rounded border border-[#00e87b]/30 bg-[#00e87b]/10 px-2 py-0.5 font-mono text-[10px] uppercase text-[#66f5b0]">
                                {projectDetail.project.targetType}
                              </span>
                            </div>
                            <button
                              onClick={() => {
                                if (projectDetail.project.primarySha256) {
                                  void navigator.clipboard.writeText(projectDetail.project.primarySha256);
                                  showToast("ok", "SHA-256 copied.");
                                }
                              }}
                              className="mt-1 inline-flex items-center gap-1.5 font-mono text-[11px] text-zinc-400 hover:text-[#00e87b]"
                            >
                              SHA-256: {shortHash(projectDetail.project.primarySha256)}
                              <Copy className="h-3 w-3" />
                            </button>
                          </div>
                          <div className="flex items-center gap-2">
                            <a
                              href={api.reportUrl(projectDetail.project.id, "markdown")}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-[#00e87b]/40"
                            >
                              <Download className="h-3.5 w-3.5" />
                              .md
                            </a>
                            <a
                              href={api.reportUrl(projectDetail.project.id, "json")}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-[#00e87b]/40"
                            >
                              <Download className="h-3.5 w-3.5" />
                              .json
                            </a>
                            <button
                              onClick={() => handleDeleteProject(projectDetail.project.id, projectDetail.project.name)}
                              className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </div>

                        <div className="mt-4 flex flex-wrap gap-1 border-t border-white/8 pt-3">
                          {[
                            { id: "summary" as ProjectTab, label: "Summary", icon: Activity },
                            { id: "jobs" as ProjectTab, label: `Jobs (${projectDetail.jobs.length})`, icon: Play },
                            { id: "findings" as ProjectTab, label: `Findings (${projectDetail.findings.length})`, icon: ShieldAlert },
                            { id: "strings" as ProjectTab, label: "Strings", icon: FileCode2 },
                            { id: "evidence" as ProjectTab, label: `Evidence (${projectDetail.evidence.length})`, icon: FileSearch },
                            { id: "unknowns" as ProjectTab, label: `Unknowns (${projectDetail.unknowns.filter((u) => u.status === "open").length})`, icon: HelpCircle },
                            { id: "copilot" as ProjectTab, label: "AI Copilot", icon: Bot },
                          ].map((tab) => {
                            const Icon = tab.icon;
                            return (
                              <button
                                key={tab.id}
                                onClick={() => setProjectTab(tab.id)}
                                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                                  projectTab === tab.id
                                    ? "border-[#00e87b]/35 bg-[#00e87b]/12 text-[#66f5b0]"
                                    : "border-transparent text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100"
                                }`}
                              >
                                <Icon className="h-3.5 w-3.5" />
                                {tab.label}
                              </button>
                            );
                          })}
                        </div>
                      </div>

                      {projectTab === "summary" && (
                        <div className="space-y-4">
                          <div className="grid gap-3 sm:grid-cols-3">
                            <MetricCard
                              label="File Entropy"
                              value={entropyEvidence?.summary?.file_entropy !== undefined && entropyEvidence?.summary?.file_entropy !== null ? String(entropyEvidence.summary.file_entropy) : "—"}
                              sub="High threshold ≥ 7.2"
                              icon={<Activity className="h-3.5 w-3.5" />}
                              tone="cyan"
                            />
                            <MetricCard
                              label="Findings"
                              value={projectDetail.findings.length}
                              sub="Real extracted checks"
                              icon={<ShieldAlert className="h-3.5 w-3.5" />}
                              tone={projectDetail.findings.length ? "danger" : "neutral"}
                            />
                            <MetricCard
                              label="Open Unknowns"
                              value={projectDetail.unknowns.filter((u) => u.status === "open").length}
                              sub="Honest coverage gaps"
                              icon={<HelpCircle className="h-3.5 w-3.5" />}
                              tone="warn"
                            />
                          </div>

                          <CollapsibleSection title="Artifact & Evidence Hierarchy (Process Tree)" badge={projectDetail.evidence.length} accent="cyan">
                            <ProcessTreeView roots={artifactTreeRoots} />
                          </CollapsibleSection>

                          {jsStats && (
                            <div className="xray-card rounded-xl p-5">
                              <h3 className="font-display text-sm font-semibold text-zinc-100">JavaScript / Electron Statistics</h3>
                              <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                                {[
                                  ["Relevant Files", jsStats.relevant_files],
                                  ["Parsed JS", jsStats.parsed_javascript_files],
                                  ["AST Nodes", jsStats.visited_ast_nodes],
                                  ["Parse Failures", jsStats.parse_failures],
                                ].map(([l, v]) => (
                                  <div key={String(l)} className="rounded-lg border border-white/8 bg-[#060809] p-3">
                                    <div className="font-mono text-[10px] uppercase text-zinc-500">{String(l)}</div>
                                    <div className="mt-1 font-mono text-lg font-semibold text-zinc-100">{String(v ?? 0)}</div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          {entropyBlocks.length > 0 && (
                            <div className="xray-card rounded-xl p-5">
                              <h3 className="font-display text-sm font-semibold text-zinc-100">Entropy Block Profile (4 KiB)</h3>
                              <div className="mt-4 h-56">
                                <ResponsiveContainer width="100%" height="100%">
                                  <BarChart data={entropyBlocks}>
                                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                                    <XAxis dataKey="name" stroke="#71717a" fontSize={11} />
                                    <YAxis domain={[0, 8]} stroke="#71717a" fontSize={11} />
                                    <Tooltip contentStyle={{ backgroundColor: "#0b0e11", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 8, fontSize: 12 }} />
                                    <Bar dataKey="entropy" radius={[4, 4, 0, 0]}>
                                      {entropyBlocks.map((b, i) => (
                                        <Cell key={i} fill={b.entropy >= 7.2 ? "#ef4444" : b.entropy <= 1.0 ? "#52525b" : "#00e87b"} />
                                      ))}
                                    </Bar>
                                  </BarChart>
                                </ResponsiveContainer>
                              </div>
                            </div>
                          )}

                          {projectDetail.artifacts[0] && (
                            <div className="xray-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
                              <div className="text-xs text-zinc-300">
                                Run additional REA check on <code className="text-[#00e87b]">{projectDetail.artifacts[0].name}</code>
                              </div>
                              <div className="flex items-center gap-2">
                                <select
                                  value={selectedRerunTool}
                                  onChange={(e) => setSelectedRerunTool(e.target.value)}
                                  className="rounded-lg border border-white/10 bg-[#060809] px-3 py-1.5 font-mono text-xs text-zinc-100"
                                >
                                  {RERUNNABLE_TOOLS.map((t) => (
                                    <option key={t.id} value={t.id}>{t.label}</option>
                                  ))}
                                </select>
                                <button
                                  onClick={handleRerunTool}
                                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-3 py-1.5 text-xs font-semibold text-[#04110b] hover:bg-[#33f096]"
                                >
                                  <Play className="h-3 w-3" />
                                  Run
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      {projectTab === "jobs" && (
                        <div className="xray-card space-y-3 rounded-xl p-5">
                          {projectDetail.jobs.map((j) => (
                            <div key={j.id} className="rounded-lg border border-white/8 bg-[#060809] p-4">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div>
                                  <div className="font-mono text-xs font-medium text-zinc-100">{j.toolName}</div>
                                  <div className="mt-0.5 font-mono text-[10px] text-zinc-500">
                                    {j.stage} {j.durationMs !== null ? `• ${j.durationMs} ms` : ""}
                                  </div>
                                </div>
                                <div className="flex items-center gap-2">
                                  {j.evidenceId && (
                                    <button
                                      onClick={() => openEvidence(j.evidenceId!)}
                                      className="rounded border border-[#00e87b]/30 bg-[#00e87b]/10 px-2 py-0.5 font-mono text-[10px] text-[#66f5b0]"
                                    >
                                      Evidence
                                    </button>
                                  )}
                                  <StatusBadge status={j.status} />
                                </div>
                              </div>
                              <div className="mt-3 h-1 w-full overflow-hidden rounded-full bg-zinc-800">
                                <div
                                  className={`h-full transition-all ${j.status === "failed" ? "bg-rose-500" : "bg-[#00e87b]"}`}
                                  style={{ width: `${j.progressPct}%` }}
                                />
                              </div>
                              {j.errorText && <p className="mt-2 text-xs text-rose-300">{j.errorText}</p>}
                            </div>
                          ))}
                        </div>
                      )}

                      {projectTab === "findings" && (
                        <div className="space-y-3">
                          {projectDetail.findings.length === 0 ? (
                            <div className="xray-card rounded-xl p-10 text-center text-xs text-zinc-400">
                              No security or exposure findings extracted from completed checks.
                            </div>
                          ) : (
                            projectDetail.findings.map((f) => (
                              <div key={f.id} className="xray-card rounded-xl p-4">
                                <div className="flex flex-wrap items-start justify-between gap-2">
                                  <div>
                                    <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.info}`}>
                                      {f.severity}
                                    </span>
                                    <span className="ml-2 font-mono text-[11px] text-zinc-400">{f.ruleId}</span>
                                    <h3 className="mt-1.5 text-sm font-semibold text-zinc-100">{f.title}</h3>
                                  </div>
                                  <button
                                    onClick={() => openEvidence(f.evidenceId)}
                                    className="rounded border border-white/10 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-[#66f5b0]"
                                  >
                                    {f.evidenceId.slice(0, 12)}…
                                  </button>
                                </div>
                                <p className="mt-2 text-xs text-zinc-300">{f.observation}</p>
                                {f.remediation && (
                                  <p className="mt-2 text-xs text-[#66f5b0]/90">Remediation: {f.remediation}</p>
                                )}
                              </div>
                            ))
                          )}
                        </div>
                      )}

                      {projectTab === "strings" && (
                        <div className="xray-card rounded-xl p-5">
                          <div className="flex flex-wrap items-center justify-between gap-3">
                            <h3 className="font-display text-sm font-semibold text-zinc-100">Extracted Strings Snapshot</h3>
                            <input
                              value={stringFilter}
                              onChange={(e) => setStringFilter(e.target.value)}
                              placeholder="Filter..."
                              className="w-56 rounded-lg border border-white/10 bg-[#060809] px-3 py-1.5 text-xs text-zinc-100 focus:border-[#00e87b] focus:outline-none"
                            />
                          </div>
                          <div className="mt-4 max-h-[26rem] overflow-auto rounded-lg border border-white/8">
                            <table className="w-full text-left font-mono text-xs">
                              <thead className="sticky top-0 bg-[#0b0e11] text-[10px] uppercase text-zinc-400">
                                <tr>
                                  <th className="px-3 py-2">Offset</th>
                                  <th className="px-3 py-2">Enc</th>
                                  <th className="px-3 py-2">Value</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-white/6">
                                {extractedStrings.map((s, i) => (
                                  <tr key={i} className="hover:bg-white/[0.02]">
                                    <td className="px-3 py-2 text-[#00e87b]">{s.offset}</td>
                                    <td className="px-3 py-2 text-zinc-500">{s.encoding}</td>
                                    <td className="break-all px-3 py-2 text-zinc-200">{s.value}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}

                      {projectTab === "evidence" && (
                        <div className="space-y-2.5">
                          {projectDetail.evidence.map((ev) => (
                            <button
                              key={ev.evidenceId}
                              onClick={() => openEvidence(ev.evidenceId)}
                              className="xray-card xray-card-hover flex w-full flex-wrap items-center justify-between gap-2 rounded-xl p-4 text-left"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="font-mono text-xs font-semibold text-[#66f5b0]">{ev.operation}</span>
                                  <span className="rounded bg-[#00e87b]/12 px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#66f5b0]">
                                    {ev.confidence ?? "observed"}
                                  </span>
                                </div>
                                <div className="mt-1 truncate font-mono text-[11px] text-zinc-500">{ev.evidenceId}</div>
                              </div>
                              <span className="font-mono text-[11px] text-zinc-400">{ev.providerName ?? ev.providerId ?? "REA"}</span>
                            </button>
                          ))}
                        </div>
                      )}

                      {projectTab === "unknowns" && (
                        <div className="space-y-2.5">
                          {projectDetail.unknowns.length === 0 ? (
                            <div className="xray-card rounded-xl p-10 text-center text-xs text-zinc-400">
                              No unknowns recorded.
                            </div>
                          ) : (
                            projectDetail.unknowns.map((u) => (
                              <div key={u.id} className="xray-card flex flex-wrap items-start justify-between gap-3 rounded-xl p-4">
                                <div className="max-w-2xl">
                                  <div className="flex items-center gap-2">
                                    <AlertTriangle className="h-4 w-4 text-amber-400" />
                                    <span className="text-xs font-medium text-zinc-100">{u.description}</span>
                                  </div>
                                  {u.reason && <p className="mt-1 text-[11px] text-zinc-400">{u.reason}</p>}
                                </div>
                                <select
                                  value={u.status}
                                  onChange={(e) => handleUpdateUnknown(u.id, e.target.value as "open" | "resolved" | "accepted")}
                                  className="rounded-lg border border-white/10 bg-[#060809] px-2.5 py-1 text-xs text-zinc-200"
                                >
                                  <option value="open">Open</option>
                                  <option value="resolved">Resolved</option>
                                  <option value="accepted">Accepted</option>
                                </select>
                              </div>
                            ))
                          )}
                        </div>
                      )}

                      {projectTab === "copilot" && (
                        <CopilotChat
                          projectId={projectDetail.project.id}
                          projectName={projectDetail.project.name}
                          initialMessages={projectDetail.copilotMessages}
                          activeProvider={engine?.copilot.provider}
                          onOpenEvidence={openEvidence}
                          onOpenSettings={() => navigate("settings")}
                        />
                      )}
                    </>
                  )}
                </div>
                }
              />
            </div>
          )}

          {/* =========== DEDICATED INTELLIGENCE & OPS PAGES =========== */}
          {route === "apk" && (
            <ApkWorkspacePage
              projects={projects}
              engine={engine}
              onOpenProject={openProject}
              onNewScan={() => navigate("new")}
              onOpenPermissions={() => navigate("permissions")}
              onOpenSettings={() => navigate("settings")}
            />
          )}

          {route === "static" && <StaticAnalysisPage onOpenApk={() => navigate("apk")} />}

          {route === "permissions" && (
            <PermissionsPage
              onOpenEvidence={openEvidence}
              onOpenSettings={() => navigate("settings")}
            />
          )}

          {route === "binary" && <BinaryExplorerPage />}

          {route === "strings" && <StringIntelPage onOpenEvidence={openEvidence} />}

          {route === "libraries" && <LibraryIntelligencePage onOpenEvidence={openEvidence} />}

          {route === "security" && <SecurityAssessmentPage projects={projects} />}

          {route === "visual" && <VisualIntelligencePage />}

          {route === "compare" && <CompareWorkspacePage />}

          {route === "copilot" && (
            <CopilotPage
              projects={projects}
              initialProjectId={selectedProjectId}
              activeProvider={engine?.copilot.provider ?? "deterministic"}
              onOpenEvidence={openEvidence}
              onOpenSettings={() => navigate("settings")}
            />
          )}

          {route === "lab" && (
            <LabPage projects={projects} onToast={showToast} />
          )}

          {route === "extintel" && (
            <ExternalIntelPage projects={projects} onToast={showToast} />
          )}

          {route === "reports" && (
            <ReportsCentrePage projects={projects} onOpenEvidence={openEvidence} />
          )}

          {route === "history" && (
            <HistoryPage onOpenEvidence={openEvidence} onOpenProject={openProject} />
          )}

          {route === "settings" && (
            <SettingsPage
              engine={engine}
              engineLoading={engineLoading}
              onRefreshEngine={() => loadEngine(true)}
              currentUser={currentUser}
              onOpenAuth={() => navigate("auth")}
              onLogout={handleLogout}
              onToast={showToast}
            />
          )}
        </main>

        {/* Bottom Radare2/ARGUS Status Bar */}
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-700/35 bg-[#0a1019] px-4 py-1.5 font-mono text-[9.5px] text-slate-500">
          <div className="flex items-center gap-3">
            <span className="text-slate-400">PROJECT X-RAY // RE WORKSTATION</span>
            <span className="hidden text-slate-700 sm:inline">|</span>
            <span className="hidden text-cyan-400/90 sm:inline">route: {route}</span>
            {selectedProjectId && (
              <span className="hidden truncate text-[#66f5b0] md:inline">
                target: {projects.find((p) => p.id === selectedProjectId)?.name ?? selectedProjectId.slice(0, 8)}
              </span>
            )}
          </div>
          <div className="flex items-center gap-3">
            <span>{overview?.totals.evidence ?? 0} evidence</span>
            <span>{overview?.totals.findings ?? 0} findings</span>
            <span className="text-[#00e87b]">SQLite WAL · Static-Only</span>
          </div>
        </footer>
      </div>

      {/* Contextual Slide-Over X-RAY COPILOT Drawer (available across every investigation page) */}
      {copilotDrawerOpen && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
          <div className="flex h-full w-full max-w-lg flex-col border-l border-white/10 bg-[#060809] shadow-2xl">
            <div className="flex items-center justify-between border-b border-white/8 px-4 py-3">
              <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-[#66f5b0]">
                <Bot className="h-4 w-4" />
                Contextual Copilot Drawer
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    setCopilotDrawerOpen(false);
                    navigate("copilot");
                  }}
                  className="rounded border border-white/10 px-2 py-1 font-mono text-[10px] text-zinc-300 hover:border-[#00e87b]/35 hover:text-[#66f5b0]"
                >
                  Full Workspace
                </button>
                <button
                  onClick={() => setCopilotDrawerOpen(false)}
                  className="rounded p-1 text-zinc-400 hover:bg-white/[0.06] hover:text-zinc-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div className="min-h-0 flex-1 p-3">
              <CopilotChat
                compact
                projectId={route === "explorer" ? selectedProjectId : selectedProjectId ?? projects[0]?.id ?? null}
                projectName={
                  projects.find((p) => p.id === (selectedProjectId ?? projects[0]?.id))?.name ?? "Workspace Overview"
                }
                activeProvider={engine?.copilot.provider}
                onOpenEvidence={openEvidence}
                onOpenSettings={() => {
                  setCopilotDrawerOpen(false);
                  navigate("settings");
                }}
              />
            </div>
          </div>
        </div>
      )}

      {/* Global Evidence Drawer */}
      <EvidenceDrawer
        evidence={drawerEvidence}
        loading={drawerLoading}
        onClose={() => setDrawerEvidence(null)}
      />
    </div>
  );
}
