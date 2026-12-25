import { createHash } from "node:crypto";
import type { ApkAnalysisResult } from "../apk/types.js";
import type { BinaryAnalysisResult } from "../binary/types.js";
import type { StaticAnalysisResult } from "../static/types.js";
import type { XRayStore } from "../store.js";

export type StringIntelCategory =
  | "url"
  | "domain"
  | "ip"
  | "email"
  | "file-path"
  | "api-endpoint"
  | "package-name"
  | "config-key"
  | "certificate-meta"
  | "database-ref"
  | "embedded-json"
  | "xml-resource"
  | "android-res-id"
  | "sensitive-value"
  | "text-constant";

export interface StringIntelRecord {
  id: string;
  category: StringIntelCategory;
  value: string;
  masked: boolean;
  sourceType: "apk" | "static" | "binary" | "evidence";
  sourceId: string;
  sourceName: string;
  projectId: string | null;
  fileLocation: string;
  offset: number | null;
  encoding: string;
  groupKey: string;
  relatedTerms: string[];
}

export interface RelationNode {
  id: string;
  label: string;
  kind: "source" | "domain" | "url" | "package" | "library" | "component";
  count: number;
}

export interface RelationEdge {
  from: string;
  to: string;
  label: string;
}

export interface StringIntelResponse {
  items: StringIntelRecord[];
  totalMatched: number;
  categoryCounts: Record<string, number>;
  groups: Array<{
    groupKey: string;
    category: StringIntelCategory;
    count: number;
    sources: string[];
    sample: string;
  }>;
  graph: {
    nodes: RelationNode[];
    edges: RelationEdge[];
  };
  regexError: string | null;
  safetyNote: string;
}

const IGNORED_XML_DOMAINS = new Set([
  "schemas.android.com",
  "www.w3.org",
  "ns.adobe.com",
  "xmlpull.org",
  "schemas.xmlsoap.org",
]);

const KNOWN_TLDS = new Set([
  "com", "org", "net", "io", "dev", "app", "edu", "gov", "co", "ai", "cloud",
  "info", "biz", "me", "uk", "de", "in", "fr", "jp", "ru", "cn", "example", "local", "test",
]);

const PLACEHOLDER_RE = /(your[_-]?|example|placeholder|changeme|dummy|sample|test[_-]?key|todo|xxxx|000000)/i;

function shannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function maskSecret(raw: string): string {
  if (raw.length <= 10) return `${raw.slice(0, 2)}••••`;
  return `${raw.slice(0, 6)}••••${raw.slice(-4)}`;
}

function makeId(parts: string[]): string {
  return `str_${createHash("sha256").update(parts.join("|")).digest("hex").slice(0, 14)}`;
}

function isValidIpv4(ip: string): boolean {
  const segs = ip.split(".");
  if (segs.length !== 4) return false;
  return segs.every((s) => {
    if (!/^\d{1,3}$/.test(s)) return false;
    const n = Number(s);
    return n >= 0 && n <= 255;
  });
}

function tryExtractSensitive(value: string): string | null {
  if (value.length < 16 || PLACEHOLDER_RE.test(value)) return null;
  const patterns: Array<[RegExp, number]> = [
    [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/, 3.0],
    [/\bAIza[0-9A-Za-z_-]{35}\b/, 3.5],
    [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, 2.5],
    [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/, 3.8],
    [/\bxox[baprs]-[0-9A-Za-z-]{16,}\b/, 3.4],
    [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, 3.8],
    [/\bsk_live_[0-9A-Za-z]{20,}\b/, 3.5],
  ];
  for (const [re, minEnt] of patterns) {
    const m = re.exec(value);
    if (m && shannonEntropy(m[0]) >= minEnt) return m[0];
  }
  return null;
}

export function classifyStringRecord(raw: string): {
  category: StringIntelCategory;
  displayValue: string;
  masked: boolean;
  groupKey: string;
  relatedTerms: string[];
} {
  const trimmed = raw.trim();

  // 1. Sensitive hardcoded value (highest priority so it's always masked)
  const secret = tryExtractSensitive(trimmed);
  if (secret) {
    return {
      category: "sensitive-value",
      displayValue: trimmed.replace(secret, maskSecret(secret)),
      masked: true,
      groupKey: "sensitive:credentials",
      relatedTerms: [],
    };
  }

  // 2. Certificate metadata
  if (/-----BEGIN CERTIFICATE-----|\bCN=[^,\n]+|\bOU=[^,\n]+|META-INF\/.+\.(RSA|DSA|EC)\b/i.test(trimmed)) {
    return {
      category: "certificate-meta",
      displayValue: trimmed,
      masked: false,
      groupKey: "cert:metadata",
      relatedTerms: [],
    };
  }

  // 3. Embedded JSON (strictly verified with JSON.parse!)
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    if (trimmed.length >= 6 && trimmed.length <= 2048) {
      try {
        JSON.parse(trimmed);
        return {
          category: "embedded-json",
          displayValue: trimmed,
          masked: false,
          groupKey: "json:literal",
          relatedTerms: [],
        };
      } catch {
        // Not valid JSON
      }
    }
  }

  // 4. XML resources
  if (/^<\?xml\b|^<(?:manifest|resources|network-security-config|application|activity|service|receiver|provider)\b/i.test(trimmed)) {
    return {
      category: "xml-resource",
      displayValue: trimmed,
      masked: false,
      groupKey: "xml:resource",
      relatedTerms: [],
    };
  }

  // 5. URLs
  const urlMatch = /\b((?:https?|wss?):\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:\/[^\s"'<>)]*)?)/i.exec(trimmed);
  if (urlMatch) {
    try {
      const u = new URL(urlMatch[1]);
      const dom = u.hostname.toLowerCase();
      if (!IGNORED_XML_DOMAINS.has(dom)) {
        return {
          category: "url",
          displayValue: trimmed,
          masked: false,
          groupKey: `domain:${dom}`,
          relatedTerms: [dom],
        };
      }
    } catch {
      // fall through
    }
  }

  // 6. Email addresses
  const emailMatch = /\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12})\b/.exec(trimmed);
  if (emailMatch) {
    const dom = emailMatch[1].split("@")[1]?.toLowerCase() ?? "";
    return {
      category: "email",
      displayValue: trimmed,
      masked: false,
      groupKey: `email:${dom}`,
      relatedTerms: dom ? [dom] : [],
    };
  }

  // 7. IP addresses
  const ipMatch = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/.exec(trimmed);
  if (ipMatch && isValidIpv4(ipMatch[1]) && !/^(?:0\.0\.0\.0|1\.0\.0\.0)$/.test(ipMatch[1])) {
    return {
      category: "ip",
      displayValue: trimmed,
      masked: false,
      groupKey: `ip:${ipMatch[1]}`,
      relatedTerms: [ipMatch[1]],
    };
  }

  // 8. Database references
  if (/\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|CREATE\s+TABLE|UPDATE\s+.+\s+SET|jdbc:|postgres(?:ql)?:\/\/|mongodb(?:\+srv)?:\/\/|\.sqlite\b|\.db\b)/i.test(trimmed)) {
    return {
      category: "database-ref",
      displayValue: trimmed,
      masked: false,
      groupKey: "db:reference",
      relatedTerms: [],
    };
  }

  // 9. API endpoint patterns
  const epMatch = /(['"`])(\/(?:api|v\d+|graphql|auth|oauth|rest|webhooks?)\/[A-Za-z0-9._:/{}-]+)\1/.exec(trimmed) ??
    /^(\/(?:api|v\d+|graphql|auth|oauth|rest|webhooks?)\/[A-Za-z0-9._:/{}-]+)$/.exec(trimmed);
  if (epMatch) {
    const ep = epMatch[2] ?? epMatch[1];
    return {
      category: "api-endpoint",
      displayValue: trimmed,
      masked: false,
      groupKey: `api:${ep.split("/").slice(0, 3).join("/")}`,
      relatedTerms: [ep],
    };
  }

  // 10. Android resource identifiers
  if (/@(?:string|drawable|mipmap|layout|xml|color|style|dimen|id)\/[A-Za-z0-9_.-]+|\b0x7f[0-9a-f]{6}\b|\bR\.(?:id|string|layout|drawable|xml)\.[A-Za-z0-9_]+/i.test(trimmed)) {
    return {
      category: "android-res-id",
      displayValue: trimmed,
      masked: false,
      groupKey: "android:resource-id",
      relatedTerms: [],
    };
  }

  // 11. Package names (strict reverse-DNS shape)
  const pkgMatch = /^(?:com|org|net|io|androidx|android|java|javax|kotlin|kotlinx|dalvik)\.[a-z0-9_]+(?:\.[a-zA-Z0-9_]+){1,6}$/.exec(trimmed);
  if (pkgMatch) {
    return {
      category: "package-name",
      displayValue: trimmed,
      masked: false,
      groupKey: `pkg:${trimmed.split(".").slice(0, 3).join(".")}`,
      relatedTerms: [trimmed],
    };
  }

  // 12. File paths
  if (/(?:^[A-Za-z]:\\[^\s]+|^(?:\/(?:etc|usr|var|home|data|system|proc|sdcard|storage|assets|res|lib)\/[^\s]+)|^(?:res|assets|lib|META-INF)\/[A-Za-z0-9_./-]+)/.test(trimmed)) {
    const prefix = trimmed.split(/[/\\]/)[0] || "path";
    return {
      category: "file-path",
      displayValue: trimmed,
      masked: false,
      groupKey: `path:${prefix}`,
      relatedTerms: [],
    };
  }

  // 13. Configuration keys
  if (/^(?:[A-Z][A-Z0-9_]{3,}\s*=|"[a-zA-Z][a-zA-Z0-9_-]{2,}"\s*:\s*["\d{[\]]|android:[a-zA-Z]+\s*=)/.test(trimmed)) {
    const keyPart = trimmed.split(/[=:]/)[0].replace(/["\s]/g, "").slice(0, 40);
    return {
      category: "config-key",
      displayValue: trimmed,
      masked: false,
      groupKey: `cfg:${keyPart || "key"}`,
      relatedTerms: [],
    };
  }

  // 14. Bare Domains
  const domMatch = /\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b/i.exec(trimmed);
  if (domMatch) {
    const cand = domMatch[1].toLowerCase();
    const tld = cand.split(".").pop() ?? "";
    if (KNOWN_TLDS.has(tld) && !IGNORED_XML_DOMAINS.has(cand) && cand.includes(".") && cand.length >= 6) {
      return {
        category: "domain",
        displayValue: trimmed,
        masked: false,
        groupKey: `domain:${cand}`,
        relatedTerms: [cand],
      };
    }
  }

  // 15. General text constant
  return {
    category: "text-constant",
    displayValue: trimmed,
    masked: false,
    groupKey: "text:constants",
    relatedTerms: [],
  };
}

export function buildStringIntelligence(
  store: XRayStore,
  options: {
    query?: string;
    isRegex?: boolean;
    category?: string;
    sourceType?: string;
    limit?: number;
  }
): StringIntelResponse {
  const all: StringIntelRecord[] = [];
  const nodesMap = new Map<string, RelationNode>();
  const edgesMap = new Map<string, RelationEdge>();

  const ensureNode = (id: string, label: string, kind: RelationNode["kind"]) => {
    const existing = nodesMap.get(id);
    if (existing) {
      existing.count++;
      return id;
    }
    nodesMap.set(id, { id, label, kind, count: 1 });
    return id;
  };
  const addEdge = (from: string, to: string, label: string) => {
    const key = `${from}->${to}:${label}`;
    if (!edgesMap.has(key) && edgesMap.size < 250) {
      edgesMap.set(key, { from, to, label });
    }
  };

  const pushStr = (
    raw: string,
    meta: {
      sourceType: StringIntelRecord["sourceType"];
      sourceId: string;
      sourceName: string;
      projectId: string | null;
      fileLocation: string;
      offset: number | null;
      encoding: string;
    }
  ) => {
    if (!raw || raw.trim().length < 4) return;
    const cls = classifyStringRecord(raw);
    const id = makeId([meta.sourceId, meta.fileLocation, String(meta.offset ?? ""), cls.displayValue.slice(0, 120)]);
    all.push({
      id,
      category: cls.category,
      value: cls.displayValue.slice(0, 320),
      masked: cls.masked,
      sourceType: meta.sourceType,
      sourceId: meta.sourceId,
      sourceName: meta.sourceName,
      projectId: meta.projectId,
      fileLocation: meta.fileLocation,
      offset: meta.offset,
      encoding: meta.encoding,
      groupKey: cls.groupKey,
      relatedTerms: cls.relatedTerms,
    });

    // Connect source -> domain/url/package nodes in relationship graph
    const srcNode = ensureNode(`src:${meta.sourceId}`, meta.sourceName, "source");
    if (cls.category === "url" && cls.relatedTerms[0]) {
      const domNode = ensureNode(`dom:${cls.relatedTerms[0]}`, cls.relatedTerms[0], "domain");
      addEdge(srcNode, domNode, "references");
    } else if (cls.category === "domain" && cls.relatedTerms[0]) {
      const domNode = ensureNode(`dom:${cls.relatedTerms[0]}`, cls.relatedTerms[0], "domain");
      addEdge(srcNode, domNode, "mentions");
    } else if (cls.category === "package-name" && cls.relatedTerms[0]) {
      const pkgNode = ensureNode(`pkg:${cls.relatedTerms[0]}`, cls.relatedTerms[0], "package");
      addEdge(srcNode, pkgNode, "package");
    }
  };

  // 1. Collect from REA inspect_file_strings Evidence records
  for (const proj of store.listProjectSummaries()) {
    const evs = store.listEvidenceByProject(proj.id);
    for (const ev of evs) {
      if (ev.operation !== "inspect_file_strings") continue;
      const sample = Array.isArray(ev.summary.sample_strings)
        ? (ev.summary.sample_strings as Array<Record<string, unknown>>)
        : [];
      for (const s of sample) {
        pushStr(String(s.value ?? ""), {
          sourceType: "evidence",
          sourceId: ev.evidenceId,
          sourceName: proj.name,
          projectId: proj.id,
          fileLocation: proj.name,
          offset: typeof s.offset === "number" ? s.offset : null,
          encoding: String(s.encoding ?? "utf-8"),
        });
      }
    }
  }

  // 2. Collect from Binary Intelligence analyses (strings + dependencies + exports)
  for (const summary of store.listBinaryAnalyses()) {
    const wrapped = store.getBinaryAnalysis(summary.id);
    if (!wrapped) continue;
    const bin = wrapped.result as unknown as BinaryAnalysisResult;
    const srcNode = ensureNode(`src:${bin.id}`, bin.file.name, "source");

    for (const dep of bin.dependencies.slice(0, 40)) {
      const libNode = ensureNode(`lib:${dep.toLowerCase()}`, dep, "library");
      addEdge(srcNode, libNode, "imports");
    }
    for (const s of bin.strings.slice(0, 120)) {
      pushStr(s.value, {
        sourceType: "binary",
        sourceId: bin.id,
        sourceName: bin.file.name,
        projectId: bin.projectId,
        fileLocation: bin.file.name,
        offset: s.offset,
        encoding: "ascii",
      });
    }
  }

  // 3. Collect from APK analyses (certs, components, package)
  for (const summary of store.listApkAnalyses()) {
    const apk = store.getApkAnalysis(summary.id) as ApkAnalysisResult | null;
    if (!apk) continue;
    const srcNode = ensureNode(`src:${apk.id}`, apk.app.label || apk.file.name, "source");
    if (apk.app.packageName) {
      const pkgNode = ensureNode(`pkg:${apk.app.packageName}`, apk.app.packageName, "package");
      addEdge(srcNode, pkgNode, "defines");
    }
    const comps = [
      ...apk.components.activities,
      ...apk.components.services,
      ...apk.components.receivers,
      ...apk.components.providers,
    ];
    for (const c of comps.slice(0, 20)) {
      const cNode = ensureNode(`cmp:${c.name}`, c.name.split(".").pop() || c.name, "component");
      addEdge(srcNode, cNode, c.kind);
    }
    for (const cert of apk.signing?.certificates ?? []) {
      if (cert.subject) {
        pushStr(`CN=${cert.subject}`, {
          sourceType: "apk",
          sourceId: apk.id,
          sourceName: apk.app.label || apk.file.name,
          projectId: apk.projectId,
          fileLocation: "META-INF / APK Signature",
          offset: null,
          encoding: "x509",
        });
      }
    }
  }

  // 4. Collect from Static Analysis (URLs, creds, packages)
  for (const summary of store.listStaticAnalyses()) {
    const sta = store.getStaticAnalysis(summary.id) as StaticAnalysisResult | null;
    if (!sta) continue;
    const srcNode = ensureNode(`src:${sta.id}`, sta.targetName, "source");
    for (const u of sta.urls.slice(0, 80)) {
      pushStr(u.url, {
        sourceType: "static",
        sourceId: sta.id,
        sourceName: sta.targetName,
        projectId: sta.projectId,
        fileLocation: u.location,
        offset: null,
        encoding: "dex-mutf8",
      });
      const domNode = ensureNode(`dom:${u.domain}`, u.domain, "domain");
      addEdge(srcNode, domNode, u.isCleartext ? "http" : "https");
    }
    for (const p of sta.packages.slice(0, 20)) {
      const pkgNode = ensureNode(`pkg:${p.name}`, p.name, "package");
      addEdge(srcNode, pkgNode, "contains");
    }
  }

  // Compute full category counts BEFORE filtering
  const categoryCounts: Record<string, number> = {};
  for (const item of all) {
    categoryCounts[item.category] = (categoryCounts[item.category] ?? 0) + 1;
  }

  // Apply search / regex / category / source filters safely
  let regex: RegExp | null = null;
  let regexError: string | null = null;
  const rawQuery = (options.query ?? "").trim();

  if (rawQuery) {
    if (options.isRegex) {
      if (rawQuery.length > 120) {
        regexError = "Regex pattern exceeds 120-character safety limit.";
      } else {
        try {
          regex = new RegExp(rawQuery, "i");
        } catch (err) {
          regexError = err instanceof Error ? err.message : "Invalid regex syntax.";
        }
      }
    }
  }

  const filtered = all.filter((item) => {
    if (options.category && options.category !== "all" && item.category !== options.category) return false;
    if (options.sourceType && options.sourceType !== "all" && item.sourceType !== options.sourceType) return false;
    if (rawQuery && !regexError) {
      if (regex) {
        return regex.test(item.value) || regex.test(item.sourceName) || regex.test(item.fileLocation);
      }
      const q = rawQuery.toLowerCase();
      return (
        item.value.toLowerCase().includes(q) ||
        item.sourceName.toLowerCase().includes(q) ||
        item.fileLocation.toLowerCase().includes(q)
      );
    }
    return true;
  });

  // Group related indicators
  const groupMap = new Map<
    string,
    { groupKey: string; category: StringIntelCategory; count: number; sources: Set<string>; sample: string }
  >();
  for (const item of filtered) {
    const g = groupMap.get(item.groupKey);
    if (g) {
      g.count++;
      g.sources.add(item.sourceName);
    } else {
      groupMap.set(item.groupKey, {
        groupKey: item.groupKey,
        category: item.category,
        count: 1,
        sources: new Set([item.sourceName]),
        sample: item.value.slice(0, 120),
      });
    }
  }
  const groups = [...groupMap.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 60)
    .map((g) => ({
      groupKey: g.groupKey,
      category: g.category,
      count: g.count,
      sources: [...g.sources],
      sample: g.sample,
    }));

  const limit = Math.min(500, Math.max(20, options.limit ?? 250));
  const nodes = [...nodesMap.values()].slice(0, 60);
  const allowedIds = new Set(nodes.map((n) => n.id));
  const edges = [...edgesMap.values()].filter((e) => allowedIds.has(e.from) && allowedIds.has(e.to));

  return {
    items: filtered.slice(0, limit),
    totalMatched: filtered.length,
    categoryCounts,
    groups,
    graph: { nodes, edges },
    regexError,
    safetyNote: "Extracted domains, URLs, and IP addresses are never contacted automatically.",
  };
}
