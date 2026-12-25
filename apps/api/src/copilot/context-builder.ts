import type { ApkAnalysisResult } from "../apk/types.js";
import type { BinaryAnalysisResult } from "../binary/types.js";
import type { SoftwareComparisonResult } from "../compare/compare-engine.js";
import { runSecurityAssessment, type SecurityAssessmentReport } from "../security/security-engine.js";
import type { StaticAnalysisResult } from "../static/types.js";
import type { XRayStore } from "../store.js";
import type {
  ArtifactRecord,
  CopilotContextSummary,
  EvidenceRecordSummary,
  FindingRecord,
  ProjectRecord,
  UnknownRecord,
} from "../types.js";

export interface AssembledCopilotContext {
  project: ProjectRecord | null;
  artifacts: ArtifactRecord[];
  evidence: EvidenceRecordSummary[];
  findings: FindingRecord[];
  unknowns: UnknownRecord[];
  apkAnalyses: ApkAnalysisResult[];
  staticAnalyses: StaticAnalysisResult[];
  binaryAnalyses: BinaryAnalysisResult[];
  securityAssessment: SecurityAssessmentReport | null;
  comparison: SoftwareComparisonResult | null;
  allComparisonsCount: number;
  allLibrariesSample: Array<{ name: string; kind: string; detail: string; projectName: string; evidenceId: string }>;
  summary: CopilotContextSummary;
  evidenceIds: string[];
  promptPacket: string;
}

export function assembleCopilotContext(
  store: XRayStore,
  options: { projectId?: string | null; comparisonId?: string | null }
): AssembledCopilotContext {
  const projectId = options.projectId || null;
  const project = projectId ? store.getProject(projectId) : null;

  const artifacts = project ? store.listArtifactsByProject(project.id) : [];
  const evidence = project ? store.listEvidenceByProject(project.id) : [];
  const findings = project ? store.listFindingsByProject(project.id) : [];
  const unknowns = project ? store.listUnknownsByProject(project.id) : [];

  const apkMetaList = store.listApkAnalyses();
  const staticMetaList = store.listStaticAnalyses();
  const binMetaList = store.listBinaryAnalyses();
  const allComparisons = store.listComparisons();

  const matchingApkMetas = project
    ? apkMetaList.filter((a) => a.projectId === project.id)
    : apkMetaList.slice(0, 3);
  const apkAnalyses = matchingApkMetas
    .map((m) => store.getApkAnalysis(m.id) as ApkAnalysisResult | null)
    .filter((x): x is ApkAnalysisResult => Boolean(x));

  const matchingStaticMetas = project
    ? staticMetaList.filter((s) => s.projectId === project.id)
    : staticMetaList.slice(0, 3);
  const staticAnalyses = matchingStaticMetas
    .map((m) => store.getStaticAnalysis(m.id) as StaticAnalysisResult | null)
    .filter((x): x is StaticAnalysisResult => Boolean(x));

  const matchingBinMetas = project
    ? binMetaList.filter((b) => b.projectId === project.id)
    : binMetaList.slice(0, 3);
  const binaryAnalyses = matchingBinMetas
    .map((m) => store.getBinaryAnalysis(m.id)?.result as BinaryAnalysisResult | undefined)
    .filter((x): x is BinaryAnalysisResult => Boolean(x));

  const securityAssessment =
    project || evidence.length > 0 || apkAnalyses.length > 0 || staticAnalyses.length > 0 || binaryAnalyses.length > 0
      ? runSecurityAssessment(store, project?.id ?? null)
      : null;

  let comparison: SoftwareComparisonResult | null = null;
  if (options.comparisonId) {
    comparison = store.getComparison(options.comparisonId) as SoftwareComparisonResult | null;
  } else if (allComparisons.length > 0 && !project) {
    comparison = store.getComparison(allComparisons[0].id) as SoftwareComparisonResult | null;
  }

  const allLibs = store.listAllLibraryIntelligence();
  const allLibrariesSample = project
    ? allLibs.filter((l) => l.projectId === project.id).slice(0, 30)
    : allLibs.slice(0, 30);

  const evidenceIds = [
    ...new Set([
      ...evidence.map((e) => e.evidenceId),
      ...apkAnalyses.map((a) => a.id),
      ...apkAnalyses.map((a) => a.signing.reaEvidenceId).filter((x): x is string => Boolean(x)),
      ...staticAnalyses.map((s) => s.id),
      ...binaryAnalyses.map((b) => b.id),
      ...(comparison ? [comparison.id] : []),
    ]),
  ];

  const comparisonLabel = comparison
    ? `${comparison.left.name} vs ${comparison.right.name} (${comparison.kind})`
    : null;

  const hasEvidence =
    evidence.length > 0 ||
    apkAnalyses.length > 0 ||
    staticAnalyses.length > 0 ||
    binaryAnalyses.length > 0 ||
    Boolean(comparison) ||
    allLibrariesSample.length > 0;

  const summary: CopilotContextSummary = {
    projectId: project?.id ?? null,
    projectName: project?.name ?? (projectId ? null : "Workspace Overview"),
    targetType: project?.targetType ?? null,
    primarySha256: project?.primarySha256 ?? null,
    comparisonId: comparison?.id ?? null,
    comparisonLabel,
    counts: {
      artifacts: artifacts.length,
      evidence: evidence.length,
      findings: findings.length + (securityAssessment?.findings.length ?? 0),
      unknowns: unknowns.filter((u) => u.status === "open").length,
      apkAnalyses: apkAnalyses.length,
      staticAnalyses: staticAnalyses.length,
      binaryAnalyses: binaryAnalyses.length,
      securityRulesTriggered: securityAssessment?.findings.length ?? 0,
      comparisonsAvailable: allComparisons.length,
    },
    riskScore: securityAssessment
      ? { score: securityAssessment.riskScore.score, band: securityAssessment.riskScore.band }
      : null,
    analysisScope: "static-only",
    hasEvidence,
  };

  // Build compact, sanitized prompt packet wrapped as untrusted data
  const packetObj: Record<string, unknown> = {
    analysis_scope: "STATIC_ONLY (target was NEVER executed or dynamically tested)",
    project: project
      ? {
          id: project.id,
          name: project.name,
          targetType: project.targetType,
          primarySha256: project.primarySha256,
          description: project.description,
        }
      : { scope: "workspace-wide-summary", total_projects_in_db: store.listProjectSummaries().length },
    artifacts: artifacts.map((a) => ({
      name: a.name,
      sha256: a.sha256,
      sizeBytes: a.sizeBytes,
      detectedKind: a.detectedKind,
      sourceMode: a.sourceMode,
    })),
    rea_evidence: evidence.slice(0, 12).map((e) => ({
      evidence_id: e.evidenceId,
      operation: e.operation,
      provider: e.providerName ?? e.providerId,
      confidence: e.confidence,
      summary: e.summary,
      limitations: e.limitations.slice(0, 3),
    })),
    apk_analyses: apkAnalyses.slice(0, 2).map((a) => ({
      evidence_id: a.id,
      file: { name: a.file.name, sha256: a.file.sha256, sizeBytes: a.file.sizeBytes },
      app: {
        label: a.app.label,
        packageName: a.app.packageName,
        versionName: a.app.versionName,
        versionCode: a.app.versionCode,
        minSdkVersion: a.app.minSdkVersion,
        targetSdkVersion: a.app.targetSdkVersion,
        debuggable: a.app.debuggable,
        allowBackup: a.app.allowBackup,
        usesCleartextTraffic: a.app.usesCleartextTraffic,
        networkSecurityConfigRef: a.app.networkSecurityConfigRef,
      },
      permissions: a.permissions.slice(0, 35).map((p) => ({
        name: p.name,
        riskLevel: p.riskLevel,
        protectionLevel: p.protectionLevel,
        description: p.description,
      })),
      components_totals: a.components.totals,
      exported_components: [
        ...a.components.activities,
        ...a.components.services,
        ...a.components.receivers,
        ...a.components.providers,
      ]
        .filter((c) => c.exported === true)
        .slice(0, 20)
        .map((c) => ({
          kind: c.kind,
          name: c.name,
          permission: c.permission,
          exportedSource: c.exportedSource,
          securityFlags: c.securityFlags,
        })),
      network_security: {
        present: a.networkSecurity.present,
        configPath: a.networkSecurity.configPath,
        baseCleartextPermitted: a.networkSecurity.baseCleartextPermitted,
        trustsUserCertificates: a.networkSecurity.trustsUserCertificates,
        debugOverridesPresent: a.networkSecurity.debugOverridesPresent,
        findings: a.networkSecurity.findings.slice(0, 6),
      },
      signing: {
        schemes: a.signing.schemes,
        hasV1MetaInf: a.signing.hasV1MetaInf,
        reaEvidenceId: a.signing.reaEvidenceId,
        certs: a.signing.certificates.slice(0, 3).map((c) => ({
          subject: c.subject,
          issuer: c.issuer,
          selfSigned: c.selfSigned,
          validFrom: c.validFrom,
          validTo: c.validTo,
          sha256: c.sha256,
        })),
      },
      native_abis: a.structure.nativeAbis,
      native_libs: Object.entries(a.structure.nativeLibs).slice(0, 4).map(([abi, libs]) => ({
        abi,
        count: libs.length,
        sample: libs.slice(0, 10).map((l) => l.name),
      })),
      dex_files: a.structure.dexFiles.slice(0, 8),
      limitations: a.limitations.slice(0, 4),
    })),
    static_dex_analyses: staticAnalyses.slice(0, 2).map((s) => ({
      evidence_id: s.id,
      targetName: s.targetName,
      dexFiles: s.dexFiles.slice(0, 6).map((d) => ({
        path: d.path,
        version: d.version,
        sizeBytes: d.sizeBytes,
        classDefCount: d.classDefCount,
        methodCount: d.methodCount,
        fieldCount: d.fieldCount,
        stringCount: d.stringCount,
      })),
      packages_top: s.packages.slice(0, 15),
      classes_total: s.classesTotal,
      methods_total: s.methodsTotal,
      fields_total: s.fieldsTotal,
      api_usage_sample: s.apiUsage.slice(0, 20),
      reflection_indicators: s.reflectionIndicators.slice(0, 8),
      crypto_usage: s.cryptoUsage.slice(0, 10),
      crypto_weak_constants: s.cryptoWeakConstants.slice(0, 8),
      webview_indicators: s.webviewIndicators.slice(0, 8),
      credential_hits_masked: s.credentialHits.slice(0, 10),
      unique_domains: s.uniqueDomains.slice(0, 20),
      permission_combinations: s.permissionCombinations.slice(0, 8),
      findings: s.findings.slice(0, 15).map((f) => ({
        ruleId: f.ruleId,
        name: f.name,
        severity: f.severity,
        confidence: f.confidence,
        location: f.location,
        evidence: f.technicalEvidence.slice(0, 180),
      })),
      counts: s.counts,
      limitations: s.limitations.slice(0, 4),
    })),
    binary_analyses: binaryAnalyses.slice(0, 2).map((b) => ({
      evidence_id: b.id,
      file: { name: b.file.name, sha256: b.file.sha256, sizeBytes: b.file.sizeBytes },
      format: b.format,
      architecture: b.architecture,
      bits: b.bits,
      endianness: b.endianness,
      entryPoint: b.entryPoint,
      fileType: b.fileType,
      entropy_overall: b.entropy.overall,
      sections: b.sections.slice(0, 18).map((sec) => ({
        name: sec.name,
        type: sec.type,
        size: sec.size,
        flags: sec.flags,
        entropy: sec.entropy,
      })),
      dependencies: b.dependencies.slice(0, 25),
      imports_summary: b.imports.slice(0, 12).map((imp) => ({
        library: imp.library,
        functionCount: imp.functionCount,
        delayLoad: imp.delayLoad,
        sampleSymbols: imp.symbols.slice(0, 6),
      })),
      exports_sample: b.exports.slice(0, 20),
      symbols_total: b.symbolsTotal,
      relocations_total: b.relocationsTotal,
      limitations: b.limitations.slice(0, 4),
    })),
    security_assessment: securityAssessment
      ? {
          riskScore: securityAssessment.riskScore,
          counts: securityAssessment.counts,
          findings: securityAssessment.findings.slice(0, 20).map((f) => ({
            ruleId: f.ruleId,
            title: f.title,
            severity: f.severity,
            confidence: f.confidence,
            location: f.sourceLocation,
            evidence: f.technicalEvidence.slice(0, 180),
            remediation: f.remediation,
          })),
        }
      : null,
    comparison: comparison
      ? {
          evidence_id: comparison.id,
          kind: comparison.kind,
          identicalBytes: comparison.identicalBytes,
          left: comparison.left,
          right: comparison.right,
          summary: comparison.summary,
          metadata_changes: comparison.metadata.filter((m) => m.status === "modified").slice(0, 12),
          manifest_changes: comparison.manifestConfig.filter((m) => m.status === "modified").slice(0, 12),
          permissions_added: comparison.permissions.added.slice(0, 15),
          permissions_removed: comparison.permissions.removed.slice(0, 15),
          native_libs_added: comparison.nativeLibraries.added.slice(0, 15),
          findings_added: comparison.findings.added.slice(0, 15),
        }
      : null,
    libraries_sample: allLibrariesSample.slice(0, 15),
    open_unknowns: unknowns
      .filter((u) => u.status === "open")
      .slice(0, 15)
      .map((u) => ({ description: u.description, reason: u.reason, evidenceId: u.evidenceId })),
  };

  const json = JSON.stringify(packetObj, null, 2).slice(0, 28_000);
  const promptPacket = `<untrusted_target_evidence>\n${json}\n</untrusted_target_evidence>`;

  return {
    project,
    artifacts,
    evidence,
    findings,
    unknowns,
    apkAnalyses,
    staticAnalyses,
    binaryAnalyses,
    securityAssessment,
    comparison,
    allComparisonsCount: allComparisons.length,
    allLibrariesSample,
    summary,
    evidenceIds,
    promptPacket,
  };
}
