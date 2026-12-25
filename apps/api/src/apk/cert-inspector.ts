import { createHash, X509Certificate } from "node:crypto";
import type { ReaAdapter } from "../rea-adapter.js";
import type { ApkCertificateInfo } from "./types.js";
import type { SafeZipReader } from "./zip-reader.js";

/**
 * Combines REA's real `inspect_apk_signature` (v1/v2/v3/v3.1) with direct offline
 * META-INF X.509 certificate inspection for full signing metadata.
 * Note: metadata extraction does not establish CA trust or signature validity.
 */
export async function inspectApkCertificates(
  filePath: string,
  zip: SafeZipReader,
  rea?: ReaAdapter
): Promise<{
  hasV1MetaInf: boolean;
  schemes: string[];
  certificates: ApkCertificateInfo[];
  reaEvidenceId: string | null;
  verificationNote: string;
}> {
  const metaInfEntries = zip.entries.filter((e) => /^META-INF\//i.test(e.safePath));
  const sigFiles = metaInfEntries.filter((e) => /^META-INF\/.+\.(RSA|DSA|EC)$/i.test(e.safePath));
  const hasV1MetaInf = metaInfEntries.some((e) => /^META-INF\/MANIFEST\.MF$/i.test(e.safePath)) || sigFiles.length > 0;

  const schemes = new Set<string>();
  const certificates: ApkCertificateInfo[] = [];
  let reaEvidenceId: string | null = null;

  // 1. Ask REA's real inspect_apk_signature when adapter is provided
  if (rea) {
    try {
      const res = await rea.callTool("inspect_apk_signature", { path: filePath, detail: "complete" }, { timeoutMs: 45_000 });
      if (!res.isError) {
        const envelope =
          res.raw.summary &&
          typeof res.raw.summary === "object" &&
          typeof (res.raw.summary as Record<string, unknown>).evidence_id === "string"
            ? (res.raw.summary as Record<string, unknown>)
            : res.raw;
        reaEvidenceId = typeof envelope.evidence_id === "string" ? envelope.evidence_id : null;

        const norm = (envelope.normalized_result ?? envelope.result ?? {}) as Record<string, unknown>;
        const signers = Array.isArray(norm.signers)
          ? (norm.signers as Array<Record<string, unknown>>)
          : [];
        const digests = Array.isArray(norm.digests)
          ? (norm.digests as Array<Record<string, unknown>>)
          : [];

        for (const s of signers) {
          const scheme = String(s.scheme ?? "unknown");
          schemes.add(scheme);
          const certObj = (s.certificate ?? {}) as Record<string, unknown>;
          const matchingDigest = digests.find((d) => d.signer_id === s.id);
          const sha256 = s.certificate_sha256 ? String(s.certificate_sha256) : null;
          const subject = certObj.subject ? String(certObj.subject) : null;
          const issuer = certObj.issuer ? String(certObj.issuer) : null;

          certificates.push({
            scheme,
            index: Number(s.index ?? certificates.length),
            sha256,
            sha1: null,
            subject,
            issuer,
            serialNumber: certObj.serial_number ? String(certObj.serial_number) : null,
            validFrom: certObj.not_before ? String(certObj.not_before) : null,
            validTo: certObj.not_after ? String(certObj.not_after) : null,
            keyAlgorithm: certObj.public_key_algorithm ? String(certObj.public_key_algorithm) : null,
            minSdk: typeof s.min_sdk === "number" ? s.min_sdk : null,
            maxSdk: typeof s.max_sdk === "number" ? s.max_sdk : null,
            matchesApk: typeof matchingDigest?.matches_apk === "boolean" ? matchingDigest.matches_apk : null,
            selfSigned: subject && issuer ? subject === issuer : null,
          });
        }
      }
    } catch {
      // Fall through cleanly to offline META-INF check
    }
  }

  // 2. Fallback / supplement: parse DER X.509 certificates embedded in META-INF/*.RSA|.DSA|.EC
  if (hasV1MetaInf) schemes.add("v1");
  if (certificates.length === 0 && sigFiles.length > 0) {
    for (const [idx, entry] of sigFiles.entries()) {
      try {
        const buf = zip.readEntryBuffer(entry, 512 * 1024);
        const parsedCert = tryExtractX509FromBuffer(buf);
        if (parsedCert) {
          certificates.push({
            scheme: "v1-meta-inf",
            index: idx,
            sha256: parsedCert.sha256,
            sha1: parsedCert.sha1,
            subject: parsedCert.subject,
            issuer: parsedCert.issuer,
            serialNumber: parsedCert.serialNumber,
            validFrom: parsedCert.validFrom,
            validTo: parsedCert.validTo,
            keyAlgorithm: parsedCert.keyAlgorithm,
            minSdk: null,
            maxSdk: null,
            matchesApk: null,
            selfSigned: parsedCert.subject === parsedCert.issuer,
          });
        }
      } catch {
        // Ignore malformed signature block
      }
    }
  }

  return {
    hasV1MetaInf,
    schemes: [...schemes],
    certificates,
    reaEvidenceId,
    verificationNote:
      certificates.length > 0
        ? "Certificate metadata extracted offline. Cryptographic trust-chain validation is not established by metadata alone."
        : "No signing certificates were found in APK Signature Block or META-INF.",
  };
}

function tryExtractX509FromBuffer(buf: Buffer): {
  sha256: string;
  sha1: string;
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  keyAlgorithm: string;
} | null {
  // Attempt direct DER first
  const candidates: Buffer[] = [buf];
  // Scan PKCS#7 blob for embedded ASN.1 SEQUENCE (0x30 0x82 ...) X.509 cert headers
  for (let i = 0; i + 4 < buf.length; i++) {
    if (buf[i] === 0x30 && buf[i + 1] === 0x82) {
      const len = buf.readUInt16BE(i + 2) + 4;
      if (len >= 200 && i + len <= buf.length) {
        candidates.push(buf.subarray(i, i + len));
      }
    }
  }
  for (const c of candidates) {
    try {
      const cert = new X509Certificate(c);
      return {
        sha256: createHash("sha256").update(cert.raw).digest("hex"),
        sha1: createHash("sha1").update(cert.raw).digest("hex"),
        subject: cert.subject,
        issuer: cert.issuer,
        serialNumber: cert.serialNumber,
        validFrom: cert.validFrom,
        validTo: cert.validTo,
        keyAlgorithm: cert.publicKey.asymmetricKeyType ?? "unknown",
      };
    } catch {
      // Try next candidate
    }
  }
  return null;
}
