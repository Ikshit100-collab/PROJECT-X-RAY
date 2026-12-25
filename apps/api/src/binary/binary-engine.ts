import { createHash, randomUUID } from "node:crypto";
import { closeSync, openSync, readSync, statSync } from "node:fs";
import { parseElf } from "./elf-parser.js";
import { parseMachO } from "./macho-parser.js";
import { parsePe } from "./pe-parser.js";
import type {
  BinaryAnalysisResult,
  BinaryCompareResult,
  BinaryFormat,
  BinaryStringEntry,
  HexWindowResponse,
} from "./types.js";

const MAX_STRING_SCAN_BYTES = 2 * 1024 * 1024; // Bounded scan for fast response on huge binaries
const MAX_ENTROPY_BLOCKS = 64;

function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / buf.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(4));
}

function detectBinaryFormat(head: Buffer): { format: BinaryFormat; machoMagic?: number } {
  if (head.length >= 4 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
    return { format: "elf" };
  }
  if (head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a) {
    return { format: "pe" };
  }
  if (head.length >= 4) {
    const m = head.readUInt32LE(0);
    if (m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe) {
      return { format: "macho", machoMagic: m };
    }
    if (m === 0xbebafeca) {
      return { format: "macho-fat", machoMagic: m };
    }
  }
  return { format: "unknown" };
}

function streamHashesAndEntropy(fd: number, fileSize: number): {
  sha256: string;
  sha1: string;
  overallEntropy: number;
  blockSize: number;
  blocks: Array<{ offset: number; length: number; entropy: number }>;
} {
  const sha256 = createHash("sha256");
  const sha1 = createHash("sha1");
  const totalFreq = new Float64Array(256);
  let totalRead = 0;

  const chunkSize = 64 * 1024;
  const buf = Buffer.allocUnsafe(chunkSize);
  let offset = 0;
  while (offset < fileSize) {
    const n = readSync(fd, buf, 0, Math.min(chunkSize, fileSize - offset), offset);
    if (n <= 0) break;
    const slice = n === chunkSize ? buf : buf.subarray(0, n);
    sha256.update(slice);
    sha1.update(slice);
    for (let i = 0; i < n; i++) totalFreq[slice[i]]++;
    totalRead += n;
    offset += n;
  }

  let overall = 0;
  if (totalRead > 0) {
    for (let i = 0; i < 256; i++) {
      if (totalFreq[i] === 0) continue;
      const p = totalFreq[i] / totalRead;
      overall -= p * Math.log2(p);
    }
  }

  // Bounded block sampling across entire file (works cleanly even on multi-GB binaries)
  const blocks: Array<{ offset: number; length: number; entropy: number }> = [];
  const blockCount = Math.min(MAX_ENTROPY_BLOCKS, Math.max(1, Math.ceil(fileSize / 4096)));
  const blockSize = Math.min(65536, Math.max(256, Math.floor(fileSize / blockCount) || 4096));
  const step = blockCount > 1 ? Math.max(blockSize, Math.floor(fileSize / blockCount)) : fileSize;
  const blockBuf = Buffer.allocUnsafe(Math.min(blockSize, fileSize || 1));

  for (let i = 0; i < blockCount; i++) {
    const bOff = i * step;
    if (bOff >= fileSize) break;
    const bLen = Math.min(blockBuf.length, fileSize - bOff);
    const n = readSync(fd, blockBuf, 0, bLen, bOff);
    if (n <= 0) break;
    blocks.push({
      offset: bOff,
      length: n,
      entropy: shannonEntropy(blockBuf.subarray(0, n)),
    });
  }

  return {
    sha256: sha256.digest("hex"),
    sha1: sha1.digest("hex"),
    overallEntropy: Number(overall.toFixed(4)),
    blockSize,
    blocks,
  };
}

function extractBoundedStrings(fd: number, fileSize: number, minLength = 5, maxStrings = 250): {
  strings: BinaryStringEntry[];
  scannedBytes: number;
} {
  const scannedBytes = Math.min(fileSize, MAX_STRING_SCAN_BYTES);
  const buf = Buffer.allocUnsafe(scannedBytes);
  const n = readSync(fd, buf, 0, scannedBytes, 0);
  const strings: BinaryStringEntry[] = [];

  let start = -1;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      const len = i - start;
      if (len >= minLength) {
        strings.push({
          offset: start,
          length: len,
          value: buf.subarray(start, Math.min(i, start + 256)).toString("ascii"),
        });
        if (strings.length >= maxStrings) return { strings, scannedBytes: n };
      }
      start = -1;
    }
  }
  if (start !== -1 && n - start >= minLength && strings.length < maxStrings) {
    strings.push({
      offset: start,
      length: n - start,
      value: buf.subarray(start, Math.min(n, start + 256)).toString("ascii"),
    });
  }
  return { strings, scannedBytes: n };
}

/**
 * Bounded, offline binary intelligence analyzer supporting ELF32/64, PE32/PE32+,
 * Mach-O 32/64, and Universal/FAT Mach-O. Never executes target binaries.
 */
export function analyzeBinaryFile(filePath: string, originalName: string, projectId: string | null = null): BinaryAnalysisResult {
  const started = Date.now();
  const stat = statSync(filePath);
  const fileSize = stat.size;
  const limitations: string[] = [
    "Static read-only inspection only — binary is never loaded or executed.",
  ];

  const fd = openSync(filePath, "r");
  try {
    const head = Buffer.alloc(Math.min(64, fileSize));
    if (head.length > 0) readSync(fd, head, 0, head.length, 0);
    const { format, machoMagic } = detectBinaryFormat(head);

    const hashEnt = streamHashesAndEntropy(fd, fileSize);
    const strRes = extractBoundedStrings(fd, fileSize);
    if (fileSize > MAX_STRING_SCAN_BYTES) {
      limitations.push(`Strings scan bounded to the first ${MAX_STRING_SCAN_BYTES} bytes for responsiveness.`);
    }

    let architecture = "Unknown";
    let bits: 32 | 64 | null = null;
    let endianness: "little" | "big" | null = null;
    let entryPoint: string | null = null;
    let fileType = "Unrecognized Binary";
    let headerFields: BinaryAnalysisResult["headerFields"] = [];
    let sections: BinaryAnalysisResult["sections"] = [];
    let segments: BinaryAnalysisResult["segments"] = [];
    let symbols: BinaryAnalysisResult["symbols"] = [];
    let symbolsTotal = 0;
    let imports: BinaryAnalysisResult["imports"] = [];
    let exports: string[] = [];
    let dependencies: string[] = [];
    let relocations: BinaryAnalysisResult["relocations"] = [];
    let relocationsTotal = 0;

    if (format === "elf") {
      const elf = parseElf(fd, fileSize);
      architecture = elf.architecture;
      bits = elf.bits;
      endianness = elf.endianness;
      entryPoint = elf.entryPoint;
      fileType = elf.fileType;
      headerFields = elf.headerFields;
      sections = elf.sections;
      segments = elf.segments;
      symbols = elf.symbols;
      symbolsTotal = elf.symbolsTotal;
      dependencies = elf.dependencies;
      relocations = elf.relocations;
      relocationsTotal = elf.relocationsTotal;
    } else if (format === "pe") {
      const pe = parsePe(fd, fileSize);
      architecture = pe.architecture;
      bits = pe.bits;
      endianness = pe.endianness;
      entryPoint = pe.entryPoint;
      fileType = pe.fileType;
      headerFields = pe.headerFields;
      sections = pe.sections;
      imports = pe.imports;
      exports = pe.exports;
      symbols = pe.symbols;
      symbolsTotal = pe.symbols.length;
      dependencies = pe.dependencies;
      relocations = pe.relocations;
      relocationsTotal = pe.relocationsTotal;
    } else if (format === "macho" || format === "macho-fat") {
      const m = parseMachO(fd, fileSize, machoMagic!);
      architecture = m.architecture;
      bits = m.bits;
      endianness = m.endianness;
      fileType = m.fileType;
      headerFields = m.headerFields;
      sections = m.sections;
      segments = m.segments;
      dependencies = m.dependencies;
      symbols = m.symbols;
      symbolsTotal = m.symbolsTotal;
    } else {
      limitations.push("File header did not match ELF, PE/COFF, or Mach-O signatures; showing entropy, hashes, strings, and raw hex.");
    }

    // Compute per-section entropy safely (capped to <= 4 MiB sample per section)
    for (const sec of sections) {
      if (sec.fileOffset >= 0 && sec.size > 0 && sec.fileOffset < fileSize) {
        const readLen = Math.min(sec.size, fileSize - sec.fileOffset, 4 * 1024 * 1024);
        const sBuf = Buffer.allocUnsafe(readLen);
        const n = readSync(fd, sBuf, 0, readLen, sec.fileOffset);
        if (n > 0) sec.entropy = shannonEntropy(sBuf.subarray(0, n));
      }
    }

    return {
      schemaVersion: "project-xray.binary.v1",
      id: `bin_${randomUUID().replace(/-/g, "")}`,
      projectId,
      analyzedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      file: {
        name: originalName,
        sizeBytes: fileSize,
        sha256: hashEnt.sha256,
        sha1: hashEnt.sha1,
      },
      format,
      architecture,
      bits,
      endianness,
      entryPoint,
      fileType,
      headerFields,
      sections,
      segments,
      symbols,
      symbolsTotal,
      imports,
      exports,
      dependencies,
      relocations,
      relocationsTotal,
      strings: strRes.strings,
      stringsScannedBytes: strRes.scannedBytes,
      entropy: {
        overall: hashEnt.overallEntropy,
        blockSize: hashEnt.blockSize,
        blocks: hashEnt.blocks,
      },
      limitations,
    };
  } finally {
    closeSync(fd);
  }
}

export function readHexWindow(
  binaryId: string,
  filePath: string,
  requestedOffset = 0,
  requestedLength = 256,
  bytesPerRow = 16
): HexWindowResponse {
  const fileSize = statSync(filePath).size;
  const length = Math.min(4096, Math.max(16, requestedLength));
  const offset = Math.max(0, Math.min(requestedOffset, Math.max(0, fileSize - 1)));
  const readLen = Math.min(length, Math.max(0, fileSize - offset));

  const fd = openSync(filePath, "r");
  let buf = Buffer.alloc(0);
  try {
    if (readLen > 0) {
      buf = Buffer.allocUnsafe(readLen);
      const n = readSync(fd, buf, 0, readLen, offset);
      buf = buf.subarray(0, n);
    }
  } finally {
    closeSync(fd);
  }

  const rows: HexWindowResponse["rows"] = [];
  for (let i = 0; i < buf.length; i += bytesPerRow) {
    const slice = buf.subarray(i, Math.min(i + bytesPerRow, buf.length));
    const hex: string[] = [];
    let ascii = "";
    for (let j = 0; j < slice.length; j++) {
      const b = slice[j];
      hex.push(b.toString(16).padStart(2, "0"));
      ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
    }
    rows.push({ offset: offset + i, hex, ascii });
  }

  return { binaryId, fileSize, offset, length: buf.length, bytesPerRow, rows };
}

export function compareBinaryMetadata(
  left: BinaryAnalysisResult,
  right: BinaryAnalysisResult
): BinaryCompareResult {
  const diffSet = (a: string[], b: string[]) => {
    const setA = new Set(a);
    const setB = new Set(b);
    return {
      added: [...setB].filter((x) => !setA.has(x)).slice(0, 100),
      removed: [...setA].filter((x) => !setB.has(x)).slice(0, 100),
    };
  };

  const secDiff = diffSet(left.sections.map((s) => s.name), right.sections.map((s) => s.name));
  const depDiff = diffSet(left.dependencies, right.dependencies);
  const symDiff = diffSet(left.symbols.map((s) => s.name), right.symbols.map((s) => s.name));
  const expDiff = diffSet(left.exports, right.exports);

  return {
    leftId: left.id,
    rightId: right.id,
    leftName: left.file.name,
    rightName: right.file.name,
    sha256Match: left.file.sha256 === right.file.sha256,
    formatMatch: left.format === right.format,
    archMatch: left.architecture === right.architecture,
    sizeDiffBytes: right.file.sizeBytes - left.file.sizeBytes,
    entropyDelta: Number((right.entropy.overall - left.entropy.overall).toFixed(4)),
    sectionsAdded: secDiff.added,
    sectionsRemoved: secDiff.removed,
    depsAdded: depDiff.added,
    depsRemoved: depDiff.removed,
    symbolsAdded: symDiff.added,
    symbolsRemoved: symDiff.removed,
    exportsAdded: expDiff.added,
    exportsRemoved: expDiff.removed,
  };
}
