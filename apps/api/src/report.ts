import type { XRayStore } from "./store.js";

export function buildMarkdownReport(store: XRayStore, projectId: string): string {
  const project = store.getProject(projectId);
  if (!project) throw new Error("Project not found.");

  const artifacts = store.listArtifactsByProject(projectId);
  const evidence = store.listEvidenceByProject(projectId);
  const findings = store.listFindingsByProject(projectId);
  const unknowns = store.listUnknownsByProject(projectId);

  const lines: string[] = [
    `# Project X-Ray Investigation Report`,
    ``,
    `- **Project:** ${project.name}`,
    `- **Target Type:** \`${project.targetType}\``,
    `- **Primary SHA-256:** \`${project.primarySha256 ?? "none"}\``,
    `- **Authorization Note:** ${project.authorizedNote}`,
    `- **Generated:** ${new Date().toISOString()}`,
    ``,
    `> **Disclaimer:** Findings reflect static/observed REA Evidence only and do not establish that an application is completely secure. Target bytes, strings, and metadata are untrusted data.`,
    ``,
    `## 1. Analyzed Artifacts (${artifacts.length})`,
    ``,
    `| Name | Kind | Bytes | SHA-256 | Source |`,
    `| --- | --- | ---: | --- | --- |`,
    ...artifacts.map(
      (a) => `| \`${a.name}\` | \`${a.detectedKind}\` | ${a.sizeBytes} | \`${a.sha256}\` | ${a.sourceMode} |`
    ),
    ``,
    `## 2. Findings (${findings.length})`,
    ``,
  ];

  if (findings.length === 0) {
    lines.push(`No findings extracted from completed checks. Unassessed checks remain listed under Open Unknowns.`);
  } else {
    lines.push(`| Severity | Rule | Title | Observation | Evidence ID |`);
    lines.push(`| --- | --- | --- | --- | --- |`);
    for (const f of findings) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${f.title.replace(/\|/g, "\\|")} | ${f.observation.replace(/\n/g, " ").replace(/\|/g, "\\|")} | \`${f.evidenceId}\` |`
      );
    }
  }

  lines.push(``, `## 3. Open Unknowns & Coverage Gaps (${unknowns.length})`, ``);
  if (unknowns.length === 0) {
    lines.push(`No open unknowns recorded.`);
  } else {
    for (const u of unknowns) {
      lines.push(`- **[${u.status.toUpperCase()}]** ${u.description}${u.reason ? ` — *${u.reason}*` : ""}`);
    }
  }

  lines.push(``, `## 4. Evidence Ledger (${evidence.length})`, ``);
  lines.push(`| Evidence ID | Operation | Provider | Confidence | Created |`);
  lines.push(`| --- | --- | --- | --- | --- |`);
  for (const e of evidence) {
    lines.push(
      `| \`${e.evidenceId}\` | \`${e.operation}\` | ${e.providerName ?? e.providerId ?? "unknown"} | ${e.confidence ?? "unknown"} | ${e.createdAt} |`
    );
  }

  return lines.join("\n") + "\n";
}

export function buildJsonReport(store: XRayStore, projectId: string): Record<string, unknown> {
  const project = store.getProject(projectId);
  if (!project) throw new Error("Project not found.");
  return {
    schema: "project-xray.report.v1",
    generatedAt: new Date().toISOString(),
    project,
    artifacts: store.listArtifactsByProject(projectId),
    jobs: store.listJobsByProject(projectId),
    evidence: store.listEvidenceByProject(projectId),
    findings: store.listFindingsByProject(projectId),
    unknowns: store.listUnknownsByProject(projectId),
    disclaimer:
      "Evidence reflects observed and derived REA static/runtime outputs. Unexamined regions and missing optional providers remain explicit unknowns.",
  };
}
