import { decodeAxml, getAttr, type AxmlElement } from "./axml-parser.js";
import type { ApkNetworkSecurityConfig } from "./types.js";
import type { SafeZipReader } from "./zip-reader.js";

/**
 * Inspects Android Network Security Configuration (`res/xml/network_security_config.xml`
 * or manifest-referenced XML path). Handles both binary AXML and plain UTF-8 XML.
 */
export function inspectNetworkSecurityConfig(
  zip: SafeZipReader,
  configRef: string | null,
  manifestUsesCleartext: boolean | null
): ApkNetworkSecurityConfig {
  const candidates = [
    configRef && !configRef.startsWith("@0x") ? configRef : null,
    "res/xml/network_security_config.xml",
    "res/xml/network_security.xml",
  ].filter((x): x is string => Boolean(x));

  let foundPath: string | null = null;
  let buf: Buffer | null = null;
  for (const c of candidates) {
    if (zip.entryMap.has(c)) {
      foundPath = c;
      buf = zip.readEntryByPath(c, 512 * 1024);
      break;
    }
  }

  // Fallback: match any res/xml/*network*security*.xml entry
  if (!buf) {
    const match = zip.entries.find((e) => /^res\/xml\/.*network.*security.*\.xml$/i.test(e.safePath));
    if (match) {
      foundPath = match.safePath;
      buf = zip.readEntryBuffer(match, 512 * 1024);
    }
  }

  if (!buf || !foundPath) {
    const findings: string[] = [];
    if (manifestUsesCleartext === true) {
      findings.push("Manifest explicitly enables android:usesCleartextTraffic=\"true\".");
    }
    return {
      present: false,
      configPath: null,
      manifestUsesCleartextTraffic: manifestUsesCleartext,
      baseCleartextPermitted: null,
      debugOverridesPresent: false,
      trustsUserCertificates: false,
      trustsSystemCertificates: true,
      domainConfigs: [],
      rawXml: null,
      findings,
    };
  }

  let rawXml = "";
  let root: AxmlElement | null = null;
  try {
    const decoded = decodeAxml(buf);
    rawXml = decoded.xml;
    root = decoded.root;
  } catch {
    rawXml = buf.toString("utf8");
  }

  const findings: string[] = [];
  let baseCleartextPermitted: boolean | null = null;
  let debugOverridesPresent = false;
  let trustsUserCertificates = false;
  let trustsSystemCertificates = false;
  const domainConfigs: ApkNetworkSecurityConfig["domainConfigs"] = [];

  if (root) {
    for (const child of root.children) {
      if (child.tag === "base-config") {
        const ct = getAttr(child, "cleartextTrafficPermitted");
        if (ct) baseCleartextPermitted = typeof ct.rawValue === "boolean" ? ct.rawValue : ct.stringValue === "true";
        const anchors = extractTrustAnchors(child);
        if (anchors.user) trustsUserCertificates = true;
        if (anchors.system) trustsSystemCertificates = true;
      } else if (child.tag === "debug-overrides") {
        debugOverridesPresent = true;
        const anchors = extractTrustAnchors(child);
        if (anchors.user) {
          findings.push("<debug-overrides> trusts user-installed CA certificates.");
        }
      } else if (child.tag === "domain-config") {
        const ct = getAttr(child, "cleartextTrafficPermitted");
        const cleartext = ct ? (typeof ct.rawValue === "boolean" ? ct.rawValue : ct.stringValue === "true") : null;
        const anchors = extractTrustAnchors(child);
        if (anchors.user) trustsUserCertificates = true;
        if (anchors.system) trustsSystemCertificates = true;
        const domains = child.children
          .filter((d) => d.tag === "domain" && d.text)
          .map((d) => d.text!.trim());
        const pinnedDigestsCount = child.children
          .filter((d) => d.tag === "pin-set")
          .reduce((acc, ps) => acc + ps.children.filter((p) => p.tag === "pin").length, 0);
        domainConfigs.push({
          domains,
          cleartextPermitted: cleartext,
          trustsUserCAs: anchors.user,
          pinnedDigestsCount,
        });
      }
    }
  } else {
    // Plain-text XML fallback inspection
    if (/cleartextTrafficPermitted\s*=\s*["']true["']/i.test(rawXml)) {
      baseCleartextPermitted = true;
    } else if (/cleartextTrafficPermitted\s*=\s*["']false["']/i.test(rawXml)) {
      baseCleartextPermitted = false;
    }
    if (/<debug-overrides\b/i.test(rawXml)) debugOverridesPresent = true;
    if (/src\s*=\s*["']user["']/i.test(rawXml)) trustsUserCertificates = true;
    if (/src\s*=\s*["']system["']/i.test(rawXml)) trustsSystemCertificates = true;
    const domainBlocks = rawXml.match(/<domain-config[\s\S]*?<\/domain-config>/gi) ?? [];
    for (const block of domainBlocks) {
      const domains = [...block.matchAll(/<domain[^>]*>([^<]+)<\/domain>/gi)].map((m) => m[1].trim());
      const ctMatch = /cleartextTrafficPermitted\s*=\s*["'](true|false)["']/i.exec(block);
      const pins = (block.match(/<pin\b/gi) ?? []).length;
      domainConfigs.push({
        domains,
        cleartextPermitted: ctMatch ? ctMatch[1].toLowerCase() === "true" : null,
        trustsUserCAs: /src\s*=\s*["']user["']/i.test(block),
        pinnedDigestsCount: pins,
      });
    }
  }

  if (baseCleartextPermitted === true || manifestUsesCleartext === true) {
    findings.push("Cleartext HTTP traffic is permitted (risk of MITM interception).");
  }
  if (trustsUserCertificates) {
    findings.push("Network security config trusts user-installed CA certificates.");
  }
  if (debugOverridesPresent) {
    findings.push("Contains <debug-overrides> block; confirm debug trust anchors are excluded from release builds.");
  }

  return {
    present: true,
    configPath: foundPath,
    manifestUsesCleartextTraffic: manifestUsesCleartext,
    baseCleartextPermitted,
    debugOverridesPresent,
    trustsUserCertificates,
    trustsSystemCertificates,
    domainConfigs,
    rawXml: rawXml.slice(0, 64_000),
    findings,
  };
}

function extractTrustAnchors(el: AxmlElement): { user: boolean; system: boolean } {
  let user = false;
  let system = false;
  for (const c of el.children) {
    if (c.tag === "trust-anchors") {
      for (const cert of c.children) {
        if (cert.tag === "certificates") {
          const src = getAttr(cert, "src")?.stringValue ?? "";
          if (src === "user") user = true;
          if (src === "system") system = true;
        }
      }
    }
  }
  return { user, system };
}
