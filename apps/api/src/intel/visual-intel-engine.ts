import type { ApkAnalysisResult } from "../apk/types.js";
import type { BinaryAnalysisResult } from "../binary/types.js";
import type { SoftwareComparisonResult } from "../compare/compare-engine.js";
import { runSecurityAssessment } from "../security/security-engine.js";
import type { StaticAnalysisResult } from "../static/types.js";
import type { XRayStore } from "../store.js";

export interface VisualNode {
  id: string;
  label: string;
  kind:
    | "app"
    | "component"
    | "permission"
    | "package"
    | "library"
    | "domain"
    | "url"
    | "binary"
    | "risk";
  meta: Record<string, string | number | boolean | null>;
}

export interface VisualEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

export interface GraphDataset {
  nodes: VisualNode[];
  edges: VisualEdge[];
  relations: string[];
  emptyReason: string | null;
}

export interface FileTreeNode {
  name: string;
  path: string;
  kind: "root" | "dir" | "file" | "section";
  size?: number;
  meta?: string;
  children: FileTreeNode[];
}

export interface TimelineEvent {
  id: string;
  timestamp: string;
  kind: "project" | "apk" | "static" | "binary" | "job" | "comparison";
  title: string;
  detail: string;
  status: string;
}

export interface VisualIntelligenceResponse {
  generatedAt: string;
  graphs: {
    components: GraphDataset;
    packages: GraphDataset;
    libraries: GraphDataset;
    permissions: GraphDataset;
    domains: GraphDataset;
  };
  fileTrees: FileTreeNode[];
  findingsDistribution: Array<{ severity: string; count: number }>;
  binarySections: Array<{
    binaryName: string;
    binaryId: string;
    format: string;
    sections: Array<{ name: string; size: number; fileOffset: number; entropy: number | null; flags: string[] }>;
  }>;
  comparisonCharts: Array<{
    id: string;
    label: string;
    added: number;
    removed: number;
    modified: number;
    unchanged: number;
  }>;
  timeline: TimelineEvent[];
  disclaimer: string;
}

function makeGraphBuilder(emptyReason: string) {
  const nodes = new Map<string, VisualNode>();
  const edges = new Map<string, VisualEdge>();
  const relations = new Set<string>();

  const addNode = (node: VisualNode) => {
    if (!nodes.has(node.id) && nodes.size < 180) {
      nodes.set(node.id, node);
    }
  };
  const addEdge = (source: string, target: string, relation: string) => {
    if (!nodes.has(source) || !nodes.has(target)) return;
    const id = `${source}__${relation}__${target}`;
    if (!edges.has(id) && edges.size < 350) {
      edges.set(id, { id, source, target, relation });
      relations.add(relation);
    }
  };
  const build = (): GraphDataset => ({
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    relations: [...relations].sort(),
    emptyReason: nodes.size === 0 ? emptyReason : null,
  });

  return { addNode, addEdge, build };
}

function insertPathIntoTree(root: FileTreeNode, filePath: string, size?: number, meta?: string) {
  const parts = filePath.split("/").filter(Boolean);
  let cur = root;
  let accum = "";
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    accum = accum ? `${accum}/${part}` : part;
    const isLeaf = i === parts.length - 1;
    let next = cur.children.find((c) => c.name === part);
    if (!next) {
      next = {
        name: part,
        path: accum,
        kind: isLeaf ? "file" : "dir",
        size: isLeaf ? size : undefined,
        meta: isLeaf ? meta : undefined,
        children: [],
      };
      cur.children.push(next);
    }
    cur = next;
  }
}

export function buildVisualIntelligence(store: XRayStore): VisualIntelligenceResponse {
  const components = makeGraphBuilder("No APK components extracted yet. Upload an APK in APK Intelligence to populate this graph.");
  const packages = makeGraphBuilder("No Java/Kotlin/JS packages extracted yet. Analyze an APK or JS target to populate this graph.");
  const libraries = makeGraphBuilder("No native library dependencies extracted yet. Analyze a PE, ELF, Mach-O, or APK file.");
  const permissions = makeGraphBuilder("No Android permissions extracted yet. Upload an APK to inspect declared permission relationships.");
  const domains = makeGraphBuilder("No URLs or domains observed in extracted evidence yet.");

  const fileTrees: FileTreeNode[] = [];
  const binarySections: VisualIntelligenceResponse["binarySections"] = [];
  const timeline: TimelineEvent[] = [];

  // Projects -> timeline
  for (const p of store.listProjectSummaries()) {
    timeline.push({
      id: `proj_${p.id}`,
      timestamp: p.createdAt,
      kind: "project",
      title: `Project created: ${p.name}`,
      detail: `Type: ${p.targetType} • SHA-256: ${p.primarySha256 ? p.primarySha256.slice(0, 12) : "n/a"}`,
      status: "recorded",
    });
  }

  // APK analyses -> components, permissions, native libs, file tree, timeline
  for (const summary of store.listApkAnalyses()) {
    const apk = store.getApkAnalysis(summary.id) as ApkAnalysisResult | null;
    if (!apk) continue;
    const appId = `apk:${apk.id}`;
    const appLabel = apk.app.label || apk.file.name;

    components.addNode({ id: appId, label: appLabel, kind: "app", meta: { package: apk.app.packageName, version: apk.app.versionName, sha256: apk.file.sha256.slice(0, 16) } });
    permissions.addNode({ id: appId, label: appLabel, kind: "app", meta: { package: apk.app.packageName, totalPermissions: apk.permissions.length } });

    const allComps = [
      ...apk.components.activities,
      ...apk.components.activityAliases,
      ...apk.components.services,
      ...apk.components.receivers,
      ...apk.components.providers,
    ];
    for (const c of allComps.slice(0, 60)) {
      const cId = `cmp:${apk.id}:${c.name}`;
      components.addNode({
        id: cId,
        label: c.name.split(".").pop() || c.name,
        kind: "component",
        meta: { fullName: c.name, componentKind: c.kind, exported: Boolean(c.exported), permission: c.permission },
      });
      components.addEdge(appId, cId, c.exported ? `exported_${c.kind}` : c.kind);
      if (c.permission) {
        const pId = `perm:${c.permission}`;
        components.addNode({ id: pId, label: c.permission.replace("android.permission.", ""), kind: "permission", meta: { fullName: c.permission } });
        components.addEdge(cId, pId, "requires_permission");
      }
    }

    for (const p of apk.permissions.slice(0, 60)) {
      const pId = `perm:${p.name}`;
      permissions.addNode({ id: pId, label: p.name.replace("android.permission.", ""), kind: "permission", meta: { fullName: p.name, riskLevel: p.riskLevel, description: p.description } });
      permissions.addEdge(appId, pId, p.riskLevel === "dangerous" ? "dangerous_permission" : "uses_permission");
      const rId = `risk:${p.riskLevel}`;
      permissions.addNode({ id: rId, label: p.riskLevel.toUpperCase(), kind: "risk", meta: { tier: p.riskLevel } });
      permissions.addEdge(pId, rId, "classified_as");
    }

    const libEntries = Object.entries(apk.structure.nativeLibs);
    if (libEntries.length > 0) {
      libraries.addNode({ id: appId, label: appLabel, kind: "app", meta: { abis: apk.structure.nativeAbis.join(", ") } });
      for (const [abi, libs] of libEntries) {
        for (const lib of libs.slice(0, 30)) {
          const lId = `lib:${abi}:${lib.name}`;
          libraries.addNode({ id: lId, label: `${lib.name} (${abi})`, kind: "library", meta: { abi, sizeBytes: lib.sizeBytes, path: lib.path } });
          libraries.addEdge(appId, lId, `bundles_${abi}`);
        }
      }
    }

    const treeRoot: FileTreeNode = { name: apk.file.name, path: apk.file.name, kind: "root", size: apk.file.sizeBytes, meta: "APK", children: [] };
    for (const entry of apk.structure.entriesPreview.slice(0, 120)) {
      insertPathIntoTree(treeRoot, entry.path, entry.uncompressedSize, entry.category);
    }
    fileTrees.push(treeRoot);

    timeline.push({
      id: `apk_${apk.id}`,
      timestamp: apk.analyzedAt,
      kind: "apk",
      title: `APK analyzed: ${appLabel}`,
      detail: `${apk.permissions.length} perms • ${apk.components.totals.all} components • ${apk.findings.length} findings`,
      status: "completed",
    });
  }

  // Static analyses -> packages, domains/URLs, timeline
  for (const summary of store.listStaticAnalyses()) {
    const sta = store.getStaticAnalysis(summary.id) as StaticAnalysisResult | null;
    if (!sta) continue;
    const sId = `sta:${sta.id}`;
    if (sta.packages.length > 0) {
      packages.addNode({ id: sId, label: sta.targetName, kind: "app", meta: { dexCount: sta.dexFiles.length, classes: sta.classesTotal } });
      for (const pkg of sta.packages.slice(0, 40)) {
        const pId = `pkg:${pkg.name}`;
        packages.addNode({ id: pId, label: pkg.name, kind: "package", meta: { classCount: pkg.classCount } });
        packages.addEdge(sId, pId, "contains_package");
      }
    }
    if (sta.urls.length > 0) {
      domains.addNode({ id: sId, label: sta.targetName, kind: "app", meta: { uniqueDomains: sta.uniqueDomains.length } });
      for (const u of sta.urls.slice(0, 40)) {
        const dId = `dom:${u.domain}`;
        const uId = `url:${u.url}`;
        domains.addNode({ id: dId, label: u.domain, kind: "domain", meta: { domain: u.domain } });
        domains.addNode({ id: uId, label: u.url.slice(0, 48), kind: "url", meta: { fullUrl: u.url, scheme: u.scheme, cleartext: u.isCleartext, location: u.location } });
        domains.addEdge(sId, dId, u.isCleartext ? "http_domain" : "https_domain");
        domains.addEdge(dId, uId, "endpoint");
      }
    }
    timeline.push({
      id: `sta_${sta.id}`,
      timestamp: sta.analyzedAt,
      kind: "static",
      title: `Static DEX analysis: ${sta.targetName}`,
      detail: `${sta.classesTotal} classes • ${sta.counts.confirmedFindings} confirmed • ${sta.counts.heuristicFindings} heuristic`,
      status: "completed",
    });
  }

  // Binary analyses -> library dependency graph, binary sections, file tree, timeline
  for (const summary of store.listBinaryAnalyses()) {
    const wrapped = store.getBinaryAnalysis(summary.id);
    if (!wrapped) continue;
    const bin = wrapped.result as unknown as BinaryAnalysisResult;
    const bId = `bin:${bin.id}`;
    libraries.addNode({ id: bId, label: bin.file.name, kind: "binary", meta: { format: bin.format, arch: bin.architecture, sizeBytes: bin.file.sizeBytes } });
    for (const dep of bin.dependencies.slice(0, 40)) {
      const dId = `dep:${dep.toLowerCase()}`;
      libraries.addNode({ id: dId, label: dep, kind: "library", meta: { library: dep } });
      libraries.addEdge(bId, dId, bin.format === "pe" ? "imports_dll" : "dynamic_dependency");
    }

    binarySections.push({
      binaryName: bin.file.name,
      binaryId: bin.id,
      format: bin.format,
      sections: bin.sections.map((s) => ({
        name: s.name,
        size: s.size,
        fileOffset: s.fileOffset,
        entropy: s.entropy,
        flags: s.flags,
      })),
    });

    const bTree: FileTreeNode = {
      name: bin.file.name,
      path: bin.file.name,
      kind: "root",
      size: bin.file.sizeBytes,
      meta: `${bin.format.toUpperCase()} ${bin.architecture}`,
      children: bin.sections.map((s) => ({
        name: s.name,
        path: `${bin.file.name}/${s.name}`,
        kind: "section",
        size: s.size,
        meta: `offset 0x${s.fileOffset.toString(16)} • ent ${s.entropy ?? "?"}`,
        children: [],
      })),
    };
    fileTrees.push(bTree);

    timeline.push({
      id: `bin_${bin.id}`,
      timestamp: bin.analyzedAt,
      kind: "binary",
      title: `Binary inspected: ${bin.file.name}`,
      detail: `${bin.format.toUpperCase()} ${bin.architecture} • ${bin.sections.length} sections • ${bin.dependencies.length} deps`,
      status: "completed",
    });
  }

  // Also include JS / REA jobs into timeline & packages
  for (const job of store.listAllHistory(40)) {
    timeline.push({
      id: `job_${job.id}`,
      timestamp: job.createdAt,
      kind: "job",
      title: `${job.toolName} (${job.projectName})`,
      detail: job.durationMs !== null ? `Duration: ${job.durationMs} ms` : job.stage,
      status: job.status,
    });
  }

  // Comparisons -> comparisonCharts + timeline
  const comparisonCharts: VisualIntelligenceResponse["comparisonCharts"] = [];
  for (const c of store.listComparisons().slice(0, 12)) {
    const full = store.getComparison(c.id) as SoftwareComparisonResult | null;
    if (!full) continue;
    comparisonCharts.push({
      id: full.id,
      label: `${full.left.name} ↔ ${full.right.name}`,
      added: full.summary.addedTotal,
      removed: full.summary.removedTotal,
      modified: full.summary.modifiedTotal,
      unchanged: full.summary.unchangedTotal,
    });
    timeline.push({
      id: `cmp_${full.id}`,
      timestamp: full.createdAt,
      kind: "comparison",
      title: `Compared ${full.left.name} vs ${full.right.name}`,
      detail: `+${full.summary.addedTotal} / -${full.summary.removedTotal} / ~${full.summary.modifiedTotal}`,
      status: full.identicalBytes ? "identical" : "diff-found",
    });
  }

  // Findings distribution from real security assessment
  const sec = runSecurityAssessment(store, null);
  const findingsDistribution = [
    { severity: "Critical", count: sec.counts.critical },
    { severity: "High", count: sec.counts.high },
    { severity: "Medium", count: sec.counts.medium },
    { severity: "Low", count: sec.counts.low },
    { severity: "Info", count: sec.counts.info },
  ];

  timeline.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  return {
    generatedAt: new Date().toISOString(),
    graphs: {
      components: components.build(),
      packages: packages.build(),
      libraries: libraries.build(),
      permissions: permissions.build(),
      domains: domains.build(),
    },
    fileTrees,
    findingsDistribution,
    binarySections,
    comparisonCharts,
    timeline: timeline.slice(0, 80),
    disclaimer: "Every node, edge, section, and timeline event is derived strictly from extracted local evidence.",
  };
}
