import { closeSync, openSync, readSync, statSync } from "node:fs";
import { inflateRawSync } from "node:zlib";

export interface ZipCentralEntry {
  rawName: string;
  safePath: string;
  suspiciousPath: boolean;
  compressionMethod: number; // 0 = STORE, 8 = DEFLATE
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  flags: number;
  encrypted: boolean;
  crc32: number;
}

export interface ZipLimits {
  maxFileBytes: number;
  maxEntries: number;
  maxSingleEntryUncompressedBytes: number;
  maxTotalUncompressedBytes: number;
  maxCompressionRatio: number;
}

export const DEFAULT_APK_ZIP_LIMITS: ZipLimits = {
  maxFileBytes: 150 * 1024 * 1024, // 150 MiB upload cap
  maxEntries: 25_000,
  maxSingleEntryUncompressedBytes: 32 * 1024 * 1024, // 32 MiB per extracted entry
  maxTotalUncompressedBytes: 1_500 * 1024 * 1024, // 1.5 GiB declared total
  maxCompressionRatio: 150, // Defend against zip bombs
};

export class ApkValidationError extends Error {
  constructor(
    public readonly code:
      | "FILE_TOO_LARGE"
      | "FILE_EMPTY"
      | "NOT_A_ZIP"
      | "CORRUPT_ZIP"
      | "TOO_MANY_ENTRIES"
      | "ZIP_BOMB_LIMIT"
      | "MISSING_MANIFEST"
      | "UNSUPPORTED_COMPRESSION"
      | "ENCRYPTED_ENTRY",
    message: string
  ) {
    super(message);
    this.name = "ApkValidationError";
  }
}

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

export function sanitizeZipPath(rawName: string): { safePath: string; suspicious: boolean } {
  const withoutNull = rawName.replace(/\0/g, "");
  const normalized = withoutNull.replace(/\\/g, "/");
  const suspicious =
    withoutNull !== rawName ||
    normalized.startsWith("/") ||
    /^[a-zA-Z]:\//.test(normalized) ||
    normalized.split("/").some((seg) => seg === "..");

  const cleanedSegments = normalized
    .split("/")
    .filter((seg) => seg.length > 0 && seg !== "." && seg !== "..");
  return {
    safePath: cleanedSegments.join("/"),
    suspicious,
  };
}

/**
 * Pure read-only ZIP reader tailored for untrusted APKs.
 * Reads only the Central Directory first, enforces strict zip-bomb/count/path limits,
 * and decompresses ONLY explicitly requested entries into memory buffers.
 * Never writes extracted files to disk and never executes target bytes.
 */
export class SafeZipReader {
  private readonly fd: number;
  readonly fileSize: number;
  readonly entries: ZipCentralEntry[] = [];
  readonly entryMap = new Map<string, ZipCentralEntry>();
  readonly suspiciousPaths: string[] = [];

  private constructor(fd: number, fileSize: number, private readonly limits: ZipLimits) {
    this.fd = fd;
    this.fileSize = fileSize;
  }

  static open(filePath: string, limits: ZipLimits = DEFAULT_APK_ZIP_LIMITS): SafeZipReader {
    const stat = statSync(filePath);
    if (stat.size === 0) {
      throw new ApkValidationError("FILE_EMPTY", "Uploaded file is empty (0 bytes).");
    }
    if (stat.size > limits.maxFileBytes) {
      throw new ApkValidationError(
        "FILE_TOO_LARGE",
        `APK file (${stat.size} bytes) exceeds maximum allowed limit (${limits.maxFileBytes} bytes).`
      );
    }

    const fd = openSync(filePath, "r");
    try {
      // Check leading ZIP signature (PK\x03\x04 or empty archive PK\x05\x06)
      const head = Buffer.alloc(4);
      const readHead = readSync(fd, head, 0, 4, 0);
      const sig = readHead >= 4 ? head.readUInt32LE(0) : 0;
      if (sig !== LFH_SIG && sig !== EOCD_SIG) {
        throw new ApkValidationError(
          "NOT_A_ZIP",
          "File does not start with a valid ZIP/APK signature (PK\\x03\\x04)."
        );
      }

      const reader = new SafeZipReader(fd, stat.size, limits);
      reader.parseCentralDirectory();
      return reader;
    } catch (err) {
      closeSync(fd);
      throw err;
    }
  }

  private readAt(offset: number, length: number): Buffer {
    if (offset < 0 || length < 0 || offset + length > this.fileSize) {
      throw new ApkValidationError("CORRUPT_ZIP", "ZIP offset/length points outside file bounds.");
    }
    const buf = Buffer.allocUnsafe(length);
    const n = readSync(this.fd, buf, 0, length, offset);
    if (n !== length) {
      throw new ApkValidationError("CORRUPT_ZIP", "Unexpected EOF while reading ZIP structure.");
    }
    return buf;
  }

  private parseCentralDirectory(): void {
    const searchLen = Math.min(this.fileSize, 65_557);
    const tailOffset = this.fileSize - searchLen;
    const tail = this.readAt(tailOffset, searchLen);

    let eocdPos = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === EOCD_SIG) {
        const commentLen = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLen <= tail.length) {
          eocdPos = i;
          break;
        }
      }
    }

    if (eocdPos === -1) {
      throw new ApkValidationError("CORRUPT_ZIP", "Could not locate ZIP End of Central Directory (EOCD).");
    }

    const totalEntries = tail.readUInt16LE(eocdPos + 10);
    const cdSize = tail.readUInt32LE(eocdPos + 12);
    const cdOffset = tail.readUInt32LE(eocdPos + 16);

    if (totalEntries > this.limits.maxEntries) {
      throw new ApkValidationError(
        "TOO_MANY_ENTRIES",
        `APK contains ${totalEntries} entries, exceeding safety limit (${this.limits.maxEntries}).`
      );
    }

    if (cdOffset + cdSize > this.fileSize) {
      throw new ApkValidationError("CORRUPT_ZIP", "ZIP Central Directory exceeds file bounds.");
    }

    const cdBuf = this.readAt(cdOffset, cdSize);
    let pos = 0;
    let totalDeclaredUncompressed = 0;

    for (let i = 0; i < totalEntries; i++) {
      if (pos + 46 > cdBuf.length) {
        throw new ApkValidationError("CORRUPT_ZIP", "Truncated Central Directory entry.");
      }
      if (cdBuf.readUInt32LE(pos) !== CD_SIG) {
        throw new ApkValidationError("CORRUPT_ZIP", "Invalid Central Directory entry signature.");
      }

      const flags = cdBuf.readUInt16LE(pos + 8);
      const compressionMethod = cdBuf.readUInt16LE(pos + 10);
      const crc32 = cdBuf.readUInt32LE(pos + 16);
      const compressedSize = cdBuf.readUInt32LE(pos + 20);
      const uncompressedSize = cdBuf.readUInt32LE(pos + 24);
      const nameLen = cdBuf.readUInt16LE(pos + 28);
      const extraLen = cdBuf.readUInt16LE(pos + 30);
      const commentLen = cdBuf.readUInt16LE(pos + 32);
      const localHeaderOffset = cdBuf.readUInt32LE(pos + 42);

      const headerEnd = pos + 46 + nameLen + extraLen + commentLen;
      if (headerEnd > cdBuf.length) {
        throw new ApkValidationError("CORRUPT_ZIP", "Central Directory entry metadata exceeds bounds.");
      }

      const rawName = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
      const { safePath, suspicious } = sanitizeZipPath(rawName);
      if (suspicious) this.suspiciousPaths.push(rawName);

      totalDeclaredUncompressed += uncompressedSize;
      if (totalDeclaredUncompressed > this.limits.maxTotalUncompressedBytes) {
        throw new ApkValidationError(
          "ZIP_BOMB_LIMIT",
          `Declared uncompressed APK size exceeds safety limit (${this.limits.maxTotalUncompressedBytes} bytes).`
        );
      }

      const entry: ZipCentralEntry = {
        rawName,
        safePath,
        suspiciousPath: suspicious,
        compressionMethod,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
        flags,
        encrypted: (flags & 0x1) !== 0,
        crc32,
      };
      this.entries.push(entry);
      if (safePath && !this.entryMap.has(safePath)) {
        this.entryMap.set(safePath, entry);
      }
      pos = headerEnd;
    }
  }

  readEntryBuffer(entry: ZipCentralEntry, maxBytes = this.limits.maxSingleEntryUncompressedBytes): Buffer {
    if (entry.encrypted) {
      throw new ApkValidationError("ENCRYPTED_ENTRY", `Entry '${entry.safePath}' is encrypted.`);
    }
    if (entry.uncompressedSize > maxBytes) {
      throw new ApkValidationError(
        "ZIP_BOMB_LIMIT",
        `Entry '${entry.safePath}' (${entry.uncompressedSize} bytes) exceeds extraction cap (${maxBytes} bytes).`
      );
    }
    if (
      entry.compressedSize > 0 &&
      entry.uncompressedSize > 1024 * 64 &&
      entry.uncompressedSize / entry.compressedSize > this.limits.maxCompressionRatio
    ) {
      throw new ApkValidationError(
        "ZIP_BOMB_LIMIT",
        `Entry '${entry.safePath}' has suspicious compression ratio (${Math.round(entry.uncompressedSize / entry.compressedSize)}x).`
      );
    }

    const lfh = this.readAt(entry.localHeaderOffset, 30);
    if (lfh.readUInt32LE(0) !== LFH_SIG) {
      throw new ApkValidationError("CORRUPT_ZIP", `Invalid Local File Header for '${entry.safePath}'.`);
    }
    const localNameLen = lfh.readUInt16LE(26);
    const localExtraLen = lfh.readUInt16LE(28);
    const dataOffset = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compressed = this.readAt(dataOffset, entry.compressedSize);

    if (entry.compressionMethod === 0) {
      return compressed;
    }
    if (entry.compressionMethod === 8) {
      const inflated = inflateRawSync(compressed, { maxOutputLength: maxBytes });
      return inflated;
    }
    throw new ApkValidationError(
      "UNSUPPORTED_COMPRESSION",
      `Unsupported compression method ${entry.compressionMethod} for '${entry.safePath}'.`
    );
  }

  readEntryByPath(safePath: string, maxBytes?: number): Buffer | null {
    const entry = this.entryMap.get(safePath);
    if (!entry) return null;
    return this.readEntryBuffer(entry, maxBytes);
  }

  /** Safely peek up to N bytes of an entry (for DEX magic/version checks without full inflate). */
  peekEntryBytes(entry: ZipCentralEntry, byteCount = 16): Buffer | null {
    if (entry.encrypted) return null;
    try {
      const lfh = this.readAt(entry.localHeaderOffset, 30);
      if (lfh.readUInt32LE(0) !== LFH_SIG) return null;
      const dataOffset = entry.localHeaderOffset + 30 + lfh.readUInt16LE(26) + lfh.readUInt16LE(28);
      if (entry.compressionMethod === 0) {
        return this.readAt(dataOffset, Math.min(byteCount, entry.compressedSize));
      }
      if (entry.compressionMethod === 8 && entry.compressedSize <= 25 * 1024 * 1024 && entry.uncompressedSize <= 40 * 1024 * 1024) {
        // Avoid decompressing giant DEX files purely for header peek — return null safely
        if (entry.uncompressedSize > 4 * 1024 * 1024) return null;
        const compressed = this.readAt(dataOffset, entry.compressedSize);
        const inflated = inflateRawSync(compressed, { maxOutputLength: Math.min(4 * 1024 * 1024, entry.uncompressedSize + 1024) });
        return inflated.subarray(0, Math.min(byteCount, inflated.length));
      }
      return null;
    } catch {
      return null;
    }
  }

  close(): void {
    closeSync(this.fd);
  }
}
