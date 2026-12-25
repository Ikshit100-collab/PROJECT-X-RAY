import type { ApkAnalysisResult } from "../apk/types.js";
import type { StaticAnalysisResult } from "../static/types.js";
import type { LabObservationBundle, StaticDynamicCorrelation } from "./types.js";

function normalizeDomain(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, "");
  return cleaned || null;
}

export function correlateStaticAndDynamic(
  apk: ApkAnalysisResult | null,
  sta: StaticAnalysisResult | null,
  obs: LabObservationBundle | null
): StaticDynamicCorrelation {
  const declaredPerms = new Set((apk?.permissions ?? []).map((p) => p.name));
  const observedPerms = new Set((obs?.permissions ?? []).map((p) => p.permission));

  const declaredAndObserved = [...declaredPerms].filter((p) => observedPerms.has(p)).sort();
  const declaredOnly = [...declaredPerms].filter((p) => !observedPerms.has(p)).sort();
  const observedWithoutDeclaration = [...observedPerms].filter((p) => !declaredPerms.has(p)).sort();

  const staticDomains = new Set<string>();
  for (const d of sta?.uniqueDomains ?? []) {
    const n = normalizeDomain(d);
    if (n) staticDomains.add(n);
  }

  const runtimeDomains = new Set<string>();
  for (const dns of obs?.dns ?? []) {
    const n = normalizeDomain(dns.query);
    if (n) runtimeDomains.add(n);
  }
  for (const net of obs?.network ?? []) {
    const n = normalizeDomain(net.hostname);
    if (n) runtimeDomains.add(n);
  }

  const staticAndObserved = [...staticDomains].filter((d) => runtimeDomains.has(d)).sort();
  const staticOnly = [...staticDomains].filter((d) => !runtimeDomains.has(d)).sort();
  const observedOnlyRuntime = [...runtimeDomains].filter((d) => !staticDomains.has(d)).sort();

  const staticFindingsCount = (apk?.findings.length ?? 0) + (sta?.findings.length ?? 0);

  let note = "No dynamic observations recorded yet. Static findings remain unverified at runtime.";
  if (obs) {
    note =
      obs.provenance === "imported-external-emulator"
        ? "Dynamic observations were imported from an external user-managed disposable emulator and correlated against static evidence."
        : "Dynamic observations were reported by the isolated X-RAY LAB runner and correlated against static evidence.";
  }

  return {
    hasStaticApk: Boolean(apk),
    hasStaticDex: Boolean(sta),
    hasDynamicObservations: Boolean(obs),
    permissions: {
      declaredAndObserved,
      declaredOnly,
      observedWithoutDeclaration,
    },
    networkDomains: {
      staticAndObserved,
      staticOnly,
      observedOnlyRuntime,
    },
    summary: {
      startupEvents: obs?.startup.length ?? 0,
      permissionEvents: obs?.permissions.length ?? 0,
      processCount: obs?.processes.length ?? 0,
      fileEvents: obs?.fileActivity.length ?? 0,
      networkConnections: obs?.network.length ?? 0,
      dnsQueries: obs?.dns.length ?? 0,
      crashes: obs?.crashes.length ?? 0,
      runtimeErrors: obs?.runtimeErrors.length ?? 0,
      staticFindingsCount,
    },
    note,
  };
}
