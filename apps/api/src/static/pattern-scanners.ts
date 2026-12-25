import type { CredentialHit, ExtractedUrlItem } from "./types.js";

const IGNORED_XML_DOMAINS = new Set([
  "schemas.android.com",
  "www.w3.org",
  "ns.adobe.com",
  "xmlpull.org",
  "schemas.xmlsoap.org",
]);

const PLACEHOLDER_RE = /(your[_-]?|example|placeholder|changeme|replace[_-]?me|dummy|sample|test[_-]?key|todo|xxxx|000000)/i;

function shannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(2));
}

function maskSecret(raw: string): string {
  if (raw.length <= 10) return `${raw.slice(0, 2)}••••`;
  return `${raw.slice(0, 6)}••••${raw.slice(-4)}`;
}

interface CredRule {
  ruleId: string;
  name: string;
  regex: RegExp;
  minEntropy: number;
  note: string;
}

const CREDENTIAL_RULES: CredRule[] = [
  {
    ruleId: "cred.aws-access-key",
    name: "AWS Access Key ID pattern",
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    minEntropy: 3.0,
    note: "Matches standard AWS IAM access key format (cannot verify live status offline).",
  },
  {
    ruleId: "cred.google-api-key",
    name: "Google API Key pattern",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/,
    minEntropy: 3.5,
    note: "Matches Google Cloud / Firebase API key format; verify API restrictions before treating as exposed.",
  },
  {
    ruleId: "cred.private-key-block",
    name: "Embedded PEM Private Key header",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    minEntropy: 2.5,
    note: "Indicates an embedded private key block in application strings/resources.",
  },
  {
    ruleId: "cred.github-token",
    name: "GitHub Personal Access Token pattern",
    regex: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/,
    minEntropy: 3.8,
    note: "Matches GitHub token prefix and length.",
  },
  {
    ruleId: "cred.slack-token",
    name: "Slack API Token pattern",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/,
    minEntropy: 3.4,
    note: "Matches Slack bot/user token format.",
  },
  {
    ruleId: "cred.jwt-literal",
    name: "Hardcoded JWT token literal",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    minEntropy: 3.8,
    note: "Matches 3-segment Base64URL JWT format (check whether it is an expired fixture or active token).",
  },
  {
    ruleId: "cred.stripe-live-key",
    name: "Stripe Live Secret Key pattern",
    regex: /\bsk_live_[0-9A-Za-z]{20,}\b/,
    minEntropy: 3.5,
    note: "Matches Stripe live secret key format.",
  },
];

export function scanStringsForCredentials(
  strings: Array<{ value: string; location: string }>
): CredentialHit[] {
  const hits: CredentialHit[] = [];
  const seen = new Set<string>();

  for (const item of strings) {
    const val = item.value;
    if (!val || val.length < 16 || val.length > 2048) continue;

    for (const rule of CREDENTIAL_RULES) {
      const match = rule.regex.exec(val);
      if (!match) continue;
      const secret = match[0];
      if (PLACEHOLDER_RE.test(val) || PLACEHOLDER_RE.test(secret)) continue;

      const ent = shannonEntropy(secret);
      if (ent < rule.minEntropy) continue;

      const key = `${rule.ruleId}:${secret}`;
      if (seen.has(key)) continue;
      seen.add(key);

      hits.push({
        ruleId: rule.ruleId,
        patternName: rule.name,
        confidence: "heuristic",
        maskedValue: maskSecret(secret),
        entropy: ent,
        location: item.location,
        note: rule.note,
      });

      if (hits.length >= 100) return hits;
    }
  }

  return hits;
}

export function extractUrlsAndDomains(
  strings: Array<{ value: string; location: string }>
): { urls: ExtractedUrlItem[]; uniqueDomains: string[] } {
  const urlRe = /\b((?:https?|wss?):\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:\/[^\s"'<>)]*)?)/gi;
  const urls: ExtractedUrlItem[] = [];
  const seenUrls = new Set<string>();
  const domains = new Set<string>();

  for (const item of strings) {
    if (!item.value || (!item.value.includes("://"))) continue;
    const matches = item.value.matchAll(urlRe);
    for (const m of matches) {
      const rawUrl = m[1].replace(/[.,;]+$/, "");
      if (seenUrls.has(rawUrl)) continue;
      try {
        const parsed = new URL(rawUrl);
        const domain = parsed.hostname.toLowerCase();
        if (!domain || IGNORED_XML_DOMAINS.has(domain)) continue;
        seenUrls.add(rawUrl);
        domains.add(domain);
        const scheme = parsed.protocol.replace(":", "");
        urls.push({
          url: rawUrl.slice(0, 240),
          scheme,
          domain,
          isCleartext: scheme === "http" || scheme === "ws",
          location: item.location,
        });
        if (urls.length >= 300) {
          return { urls, uniqueDomains: [...domains].sort() };
        }
      } catch {
        // Ignore malformed URL fragments
      }
    }
  }

  return { urls, uniqueDomains: [...domains].sort() };
}

export function detectWeakCryptoConstants(
  strings: Array<{ value: string; location: string }>
): Array<{ value: string; location: string; note: string }> {
  const weakPatterns: Array<{ regex: RegExp; note: string }> = [
    { regex: /^AES\/ECB(?:\/|$)/i, note: "ECB mode does not hide identical plaintext blocks (no IV/nonce)." },
    { regex: /^DES(?:ede)?(?:\/|$)/i, note: "Legacy DES/3DES cipher has small block size and weak effective strength." },
    { regex: /^(?:RC4|ARCFOUR)$/i, note: "RC4 stream cipher is cryptographically broken and deprecated." },
    { regex: /^MD5$/i, note: "MD5 is vulnerable to collisions; avoid for security integrity or password hashing." },
    { regex: /^SHA-?1$/i, note: "SHA-1 is weak against collision attacks in security-sensitive contexts." },
  ];

  const found: Array<{ value: string; location: string; note: string }> = [];
  const seen = new Set<string>();

  for (const s of strings) {
    const trimmed = s.value.trim();
    if (!trimmed || trimmed.length > 48) continue;
    for (const p of weakPatterns) {
      if (p.regex.test(trimmed)) {
        const key = `${trimmed.toUpperCase()}`;
        if (seen.has(key)) continue;
        seen.add(key);
        found.push({ value: trimmed, location: s.location, note: p.note });
      }
    }
  }
  return found;
}
