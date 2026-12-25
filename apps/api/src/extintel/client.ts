import { createHash } from "node:crypto";
import type { XRayConfig } from "../config.js";
import type { RateLimiter } from "../security/rate-limiter.js";
import type { XRayStore } from "../store.js";
import { resolveExtIntelRuntime } from "./config.js";
import type {
  ExtIntelEnvelope,
  ExtIntelProviderId,
  NvdCveMatch,
  OsvVulnMatch,
  PackageMetadataResult,
  VirusTotalHashReport,
} from "./types.js";

const DISTINCTION_NOTICE =
  "External intelligence match from a third-party/public source — NOT a locally confirmed vulnerability. Verify applicability manually.";

function makeCacheKey(provider: ExtIntelProviderId, parts: string[]): string {
  return `${provider}:${createHash("sha256").update(parts.join("|").toLowerCase()).digest("hex").slice(0, 32)}`;
}

function envelopeBase<T>(
  provider: ExtIntelProviderId,
  sourceAttribution: string,
  sourceUrl: string,
  partial: Partial<ExtIntelEnvelope<T>>
): ExtIntelEnvelope<T> {
  return {
    provider,
    sourceAttribution,
    sourceUrl,
    provenance: "external-intelligence",
    localConfirmation: false,
    distinctionNotice: DISTINCTION_NOTICE,
    status: "ok",
    cached: false,
    stale: false,
    lastCheckedAt: new Date().toISOString(),
    expiresAt: null,
    error: null,
    data: null,
    ...partial,
  };
}

async function cachedLookup<T>(params: {
  config: XRayConfig;
  store: XRayStore;
  limiter: RateLimiter;
  provider: ExtIntelProviderId;
  lookupType: string;
  queryLabel: string;
  sourceAttribution: string;
  sourceUrl: string;
  projectId?: string | null;
  forceRefresh?: boolean;
  rateMax: number;
  rateWindowMs: number;
  requiresKey?: boolean;
  hasKey?: boolean;
  fetcher: () => Promise<{ data: T | null; matchCount: number; notFound?: boolean }>;
}): Promise<ExtIntelEnvelope<T>> {
  const rt = resolveExtIntelRuntime(params.config, params.store);
  const record = (status: string, matchCount: number, cached: boolean, err?: string | null) => {
    params.store.addExtIntelHistory({
      projectId: params.projectId ?? null,
      provider: params.provider,
      lookupType: params.lookupType,
      query: params.queryLabel,
      status,
      matchCount,
      cached,
      sourceUrl: params.sourceUrl,
      errorText: err ?? null,
    });
  };

  if (!rt.isEnabled(params.provider)) {
    const msg = `${params.sourceAttribution} integration is currently disabled in API Configuration.`;
    record("disabled", 0, false, msg);
    return envelopeBase(params.provider, params.sourceAttribution, params.sourceUrl, {
      status: "disabled",
      error: msg,
    });
  }

  if (params.requiresKey && !params.hasKey) {
    const msg = `${params.sourceAttribution} requires an authorized API key configured in External Intel → API Config.`;
    record("no_key", 0, false, msg);
    return envelopeBase(params.provider, params.sourceAttribution, params.sourceUrl, {
      status: "no_key",
      error: msg,
    });
  }

  const cacheKey = makeCacheKey(params.provider, [params.lookupType, params.queryLabel]);
  const cachedRow = params.store.getExtIntelCache(cacheKey);
  const nowMs = Date.now();
  const isFresh = cachedRow && new Date(cachedRow.expiresAt).getTime() > nowMs;

  if (cachedRow && isFresh && !params.forceRefresh) {
    const parsed = JSON.parse(cachedRow.responseJson) as T;
    record("ok", Array.isArray(parsed) ? parsed.length : parsed ? 1 : 0, true);
    return envelopeBase(params.provider, params.sourceAttribution, cachedRow.sourceUrl || params.sourceUrl, {
      status: "ok",
      cached: true,
      stale: false,
      lastCheckedAt: cachedRow.fetchedAt,
      expiresAt: cachedRow.expiresAt,
      data: parsed,
    });
  }

  const rl = params.limiter.check(`ext:${params.provider}`, params.rateMax, params.rateWindowMs);
  if (!rl.allowed) {
    if (cachedRow) {
      const parsed = JSON.parse(cachedRow.responseJson) as T;
      const msg = `Rate limit reached (${rl.retryAfterSec}s retry); serving stale cached response.`;
      record("ok", Array.isArray(parsed) ? parsed.length : 1, true, msg);
      return envelopeBase(params.provider, params.sourceAttribution, cachedRow.sourceUrl || params.sourceUrl, {
        status: "ok",
        cached: true,
        stale: true,
        lastCheckedAt: cachedRow.fetchedAt,
        expiresAt: cachedRow.expiresAt,
        error: msg,
        data: parsed,
      });
    }
    const msg = `Rate limit reached for ${params.sourceAttribution}. Retry in ${rl.retryAfterSec}s.`;
    record("rate_limited", 0, false, msg);
    return envelopeBase(params.provider, params.sourceAttribution, params.sourceUrl, {
      status: "rate_limited",
      error: msg,
    });
  }

  try {
    const res = await params.fetcher();
    const fetchedAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + rt.cacheTtlMs).toISOString();
    if (res.notFound || res.data === null) {
      record("not_found", 0, false);
      return envelopeBase<T>(params.provider, params.sourceAttribution, params.sourceUrl, {
        status: "not_found",
        lastCheckedAt: fetchedAt,
        data: null,
      });
    }
    params.store.saveExtIntelCache({
      cacheKey,
      provider: params.provider,
      queryLabel: params.queryLabel,
      sourceUrl: params.sourceUrl,
      confidenceLabel: "external-intelligence",
      responseJson: JSON.stringify(res.data),
      fetchedAt,
      expiresAt,
    });
    record("ok", res.matchCount, false);
    return envelopeBase(params.provider, params.sourceAttribution, params.sourceUrl, {
      status: "ok",
      cached: false,
      stale: false,
      lastCheckedAt: fetchedAt,
      expiresAt,
      data: res.data,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Upstream request failed.";
    if (cachedRow) {
      const parsed = JSON.parse(cachedRow.responseJson) as T;
      const fallbackMsg = `Upstream unavailable (${msg}); serving stale cached result.`;
      record("ok", Array.isArray(parsed) ? parsed.length : 1, true, fallbackMsg);
      return envelopeBase(params.provider, params.sourceAttribution, cachedRow.sourceUrl || params.sourceUrl, {
        status: "ok",
        cached: true,
        stale: true,
        lastCheckedAt: cachedRow.fetchedAt,
        expiresAt: cachedRow.expiresAt,
        error: fallbackMsg,
        data: parsed,
      });
    }
    record("unavailable", 0, false, msg);
    return envelopeBase(params.provider, params.sourceAttribution, params.sourceUrl, {
      status: "unavailable",
      error: `${params.sourceAttribution} unavailable: ${msg}`,
    });
  }
}

export async function lookupOsv(
  config: XRayConfig,
  store: XRayStore,
  limiter: RateLimiter,
  input: { ecosystem: string; name: string; version?: string; projectId?: string | null; forceRefresh?: boolean }
): Promise<ExtIntelEnvelope<OsvVulnMatch[]>> {
  const eco = input.ecosystem.trim();
  const name = input.name.trim();
  const version = input.version?.trim() || undefined;
  const label = `${eco}:${name}${version ? `@${version}` : ""}`;
  return cachedLookup<OsvVulnMatch[]>({
    config,
    store,
    limiter,
    provider: "osv",
    lookupType: "osv-query",
    queryLabel: label,
    sourceAttribution: "OSV (Open Source Vulnerabilities)",
    sourceUrl: "https://api.osv.dev/v1/query",
    projectId: input.projectId,
    forceRefresh: input.forceRefresh,
    rateMax: 30,
    rateWindowMs: 60_000,
    fetcher: async () => {
      const body: Record<string, unknown> = { package: { ecosystem: eco, name } };
      if (version) body.version = version;
      const res = await fetch("https://api.osv.dev/v1/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as {
        vulns?: Array<{
          id?: string;
          aliases?: string[];
          summary?: string;
          details?: string;
          published?: string;
          modified?: string;
          database_specific?: { severity?: string };
        }>;
      };
      const matches: OsvVulnMatch[] = (json.vulns ?? []).slice(0, 40).map((v) => ({
        id: String(v.id ?? "UNKNOWN"),
        aliases: Array.isArray(v.aliases) ? v.aliases : [],
        summary: String(v.summary || v.details || "No summary provided.").slice(0, 300),
        severity: v.database_specific?.severity ?? null,
        published: v.published ?? null,
        modified: v.modified ?? null,
        referenceUrl: `https://osv.dev/vulnerability/${encodeURIComponent(String(v.id ?? ""))}`,
      }));
      return { data: matches, matchCount: matches.length };
    },
  });
}

export async function lookupNvd(
  config: XRayConfig,
  store: XRayStore,
  limiter: RateLimiter,
  input: { query?: string; cveId?: string; projectId?: string | null; forceRefresh?: boolean }
): Promise<ExtIntelEnvelope<NvdCveMatch[]>> {
  const rt = resolveExtIntelRuntime(config, store);
  const cveId = input.cveId?.trim().toUpperCase();
  const keyword = input.query?.trim();
  const qParam = cveId
    ? `cveId=${encodeURIComponent(cveId)}`
    : `keywordSearch=${encodeURIComponent(keyword || "")}&resultsPerPage=15`;
  const sourceUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?${qParam}`;
  return cachedLookup<NvdCveMatch[]>({
    config,
    store,
    limiter,
    provider: "nvd",
    lookupType: cveId ? "nvd-cve" : "nvd-keyword",
    queryLabel: cveId || keyword || "",
    sourceAttribution: "NIST NVD v2.0",
    sourceUrl,
    projectId: input.projectId,
    forceRefresh: input.forceRefresh,
    rateMax: rt.nvdKey.value ? 45 : 5,
    rateWindowMs: 30_000,
    fetcher: async () => {
      const headers: Record<string, string> = {};
      if (rt.nvdKey.value) headers.apiKey = rt.nvdKey.value;
      const res = await fetch(sourceUrl, { headers, signal: AbortSignal.timeout(12_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as {
        vulnerabilities?: Array<{
          cve?: {
            id?: string;
            published?: string;
            lastModified?: string;
            descriptions?: Array<{ lang?: string; value?: string }>;
            metrics?: {
              cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
              cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
            };
          };
        }>;
      };
      const matches: NvdCveMatch[] = (json.vulnerabilities ?? []).slice(0, 20).map((item) => {
        const cve = item.cve ?? {};
        const desc = cve.descriptions?.find((d) => d.lang === "en")?.value ?? cve.descriptions?.[0]?.value ?? "";
        const m = cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV30?.[0]?.cvssData;
        const id = String(cve.id ?? "UNKNOWN");
        return {
          cveId: id,
          description: desc.slice(0, 360),
          cvssScore: typeof m?.baseScore === "number" ? m.baseScore : null,
          cvssSeverity: m?.baseSeverity ?? null,
          published: cve.published ?? null,
          lastModified: cve.lastModified ?? null,
          referenceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
        };
      });
      return { data: matches, matchCount: matches.length };
    },
  });
}

export async function lookupVirusTotalHash(
  config: XRayConfig,
  store: XRayStore,
  limiter: RateLimiter,
  input: { sha256: string; projectId?: string | null; forceRefresh?: boolean }
): Promise<ExtIntelEnvelope<VirusTotalHashReport>> {
  const rt = resolveExtIntelRuntime(config, store);
  const sha = input.sha256.trim().toLowerCase();
  const sourceUrl = `https://www.virustotal.com/gui/file/${sha}`;
  return cachedLookup<VirusTotalHashReport>({
    config,
    store,
    limiter,
    provider: "virustotal",
    lookupType: "vt-hash-only",
    queryLabel: sha,
    sourceAttribution: "VirusTotal API v3 (Hash-Only — No Upload)",
    sourceUrl,
    projectId: input.projectId,
    forceRefresh: input.forceRefresh,
    rateMax: 4,
    rateWindowMs: 60_000,
    requiresKey: true,
    hasKey: Boolean(rt.vtKey.value),
    fetcher: async () => {
      const res = await fetch(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(sha)}`, {
        method: "GET", // STRICT READ-ONLY HASH LOOKUP — NEVER POST/UPLOAD FILES
        headers: { "x-apikey": rt.vtKey.value! },
        signal: AbortSignal.timeout(10_000),
      });
      if (res.status === 404) return { data: null, matchCount: 0, notFound: true };
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as {
        data?: {
          attributes?: {
            last_analysis_stats?: {
              malicious?: number;
              suspicious?: number;
              undetected?: number;
              harmless?: number;
              timeout?: number;
            };
            reputation?: number;
            type_description?: string;
            meaningful_name?: string;
            last_analysis_date?: number;
          };
        };
      };
      const attr = json.data?.attributes ?? {};
      const stats = attr.last_analysis_stats ?? {};
      return {
        data: {
          sha256: sha,
          fileUploadPerformed: false,
          detectionSummary: {
            malicious: Number(stats.malicious ?? 0),
            suspicious: Number(stats.suspicious ?? 0),
            undetected: Number(stats.undetected ?? 0),
            harmless: Number(stats.harmless ?? 0),
            timeout: Number(stats.timeout ?? 0),
          },
          reputation: typeof attr.reputation === "number" ? attr.reputation : null,
          typeDescription: attr.type_description ?? null,
          meaningfulName: attr.meaningful_name ?? null,
          lastAnalysisDate: attr.last_analysis_date
            ? new Date(attr.last_analysis_date * 1000).toISOString()
            : null,
          referenceUrl: sourceUrl,
        },
        matchCount: 1,
      };
    },
  });
}

export async function lookupPackageMetadata(
  config: XRayConfig,
  store: XRayStore,
  limiter: RateLimiter,
  input: { registry: "npm" | "maven" | "pypi"; name: string; projectId?: string | null; forceRefresh?: boolean }
): Promise<ExtIntelEnvelope<PackageMetadataResult>> {
  const pkg = input.name.trim();
  const reg = input.registry;
  const sourceUrl =
    reg === "npm"
      ? `https://www.npmjs.com/package/${encodeURIComponent(pkg)}`
      : reg === "pypi"
      ? `https://pypi.org/project/${encodeURIComponent(pkg)}/`
      : `https://central.sonatype.com/search?q=${encodeURIComponent(pkg)}`;

  return cachedLookup<PackageMetadataResult>({
    config,
    store,
    limiter,
    provider: "packages",
    lookupType: `pkg-${reg}`,
    queryLabel: `${reg}:${pkg}`,
    sourceAttribution: reg === "npm" ? "npm Registry" : reg === "pypi" ? "PyPI" : "Maven Central",
    sourceUrl,
    projectId: input.projectId,
    forceRefresh: input.forceRefresh,
    rateMax: 30,
    rateWindowMs: 60_000,
    fetcher: async () => {
      if (reg === "npm") {
        const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkg)}`, {
          signal: AbortSignal.timeout(10_000),
        });
        if (res.status === 404) return { data: null, matchCount: 0, notFound: true };
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const j = (await res.json()) as {
          name?: string;
          description?: string;
          license?: string | { type?: string };
          homepage?: string;
          "dist-tags"?: { latest?: string };
          time?: Record<string, string>;
        };
        const latest = j["dist-tags"]?.latest ?? null;
        return {
          data: {
            registry: "npm",
            name: String(j.name ?? pkg),
            latestVersion: latest,
            description: j.description ?? null,
            license: typeof j.license === "string" ? j.license : j.license?.type ?? null,
            homepage: j.homepage ?? null,
            lastPublished: latest && j.time?.[latest] ? j.time[latest] : j.time?.modified ?? null,
            referenceUrl: sourceUrl,
          },
          matchCount: 1,
        };
      }
      if (reg === "pypi") {
        const res = await fetch(`https://pypi.org/pypi/${encodeURIComponent(pkg)}/json`, {
          signal: AbortSignal.timeout(10_000),
        });
        if (res.status === 404) return { data: null, matchCount: 0, notFound: true };
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const j = (await res.json()) as {
          info?: { name?: string; version?: string; summary?: string; license?: string; home_page?: string };
        };
        return {
          data: {
            registry: "pypi",
            name: String(j.info?.name ?? pkg),
            latestVersion: j.info?.version ?? null,
            description: j.info?.summary ?? null,
            license: j.info?.license || null,
            homepage: j.info?.home_page || null,
            lastPublished: null,
            referenceUrl: sourceUrl,
          },
          matchCount: 1,
        };
      }
      // Maven Central
      const parts = pkg.split(":");
      const q = parts.length === 2 ? `g:${parts[0]} AND a:${parts[1]}` : pkg;
      const res = await fetch(`https://search.maven.org/solrsearch/select?q=${encodeURIComponent(q)}&rows=1&wt=json`, {
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const j = (await res.json()) as {
        response?: { docs?: Array<{ g?: string; a?: string; latestVersion?: string; timestamp?: number }> };
      };
      const doc = j.response?.docs?.[0];
      if (!doc) return { data: null, matchCount: 0, notFound: true };
      return {
        data: {
          registry: "maven",
          name: `${doc.g ?? ""}:${doc.a ?? pkg}`,
          latestVersion: doc.latestVersion ?? null,
          description: "Maven Central artifact metadata",
          license: null,
          homepage: sourceUrl,
          lastPublished: doc.timestamp ? new Date(doc.timestamp).toISOString() : null,
          referenceUrl: sourceUrl,
        },
        matchCount: 1,
      };
    },
  });
}
