import { readSync } from "node:fs";
import type { BinarySection, BinarySegment, BinarySymbol } from "./types.js";

const CPU_TYPES: Record<number, string> = {
  7: "x86 (i386)",
  0x01000007: "x86_64",
  12: "ARM",
  0x0100000c: "ARM64",
  0x0200000c: "ARM64_32",
};

const FILE_TYPES: Record<number, string> = {
  1: "MH_OBJECT",
  2: "MH_EXECUTE",
  6: "MH_DYLIB",
  7: "MH_DYLINKER",
  8: "MH_BUNDLE",
  10: "MH_DSYM",
};

function readRange(fd: number, offset: number, length: number, fileSize: number): Buffer {
  if (offset < 0 || length <= 0 || offset >= fileSize) return Buffer.alloc(0);
  const clamped = Math.min(length, fileSize - offset);
  const buf = Buffer.allocUnsafe(clamped);
  const n = readSync(fd, buf, 0, clamped, offset);
  return n === clamped ? buf : buf.subarray(0, n);
}

function readCString(buf: Buffer, offset: number, maxLen = 128): string {
  if (offset < 0 || offset >= buf.length) return "";
  let end = offset;
  const max = Math.min(buf.length, offset + maxLen);
  while (end < max && buf[end] !== 0) end++;
  return buf.subarray(offset, end).toString("utf8");
}

export interface ParsedMachO {
  architecture: string;
  bits: 32 | 64 | null;
  endianness: "little" | "big";
  fileType: string;
  headerFields: Array<{ label: string; value: string }>;
  sections: BinarySection[];
  segments: BinarySegment[];
  dependencies: string[];
  symbols: BinarySymbol[];
  symbolsTotal: number;
}

export function parseMachO(fd: number, fileSize: number, magic: number): ParsedMachO {
  // Handle Universal/FAT Mach-O header (0xcafebabe big-endian)
  if (magic === 0xbebafeca) {
    const hdr = readRange(fd, 0, 8, fileSize);
    const nfat = Math.min(hdr.readUInt32BE(4), 16);
    const arches: string[] = [];
    for (let i = 0; i < nfat; i++) {
      const slice = readRange(fd, 8 + i * 20, 20, fileSize);
      if (slice.length < 20) break;
      const cpu = slice.readUInt32BE(0);
      arches.push(CPU_TYPES[cpu] ?? `CPU_0x${cpu.toString(16)}`);
    }
    return {
      architecture: `Universal (${arches.join(", ")})`,
      bits: 64,
      endianness: "big",
      fileType: "Mach-O Universal (FAT) Binary",
      headerFields: [
        { label: "Format", value: "FAT / Universal Mach-O" },
        { label: "Slice Count", value: String(nfat) },
        { label: "Architectures", value: arches.join(", ") || "Unknown" },
      ],
      sections: [],
      segments: [],
      dependencies: [],
      symbols: [],
      symbolsTotal: 0,
    };
  }

  const is64 = magic === 0xfeedfacf || magic === 0xcffaedfe;
  const le = magic === 0xfeedface || magic === 0xfeedfacf;
  const u32 = (b: Buffer, o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
  const u64 = (b: Buffer, o: number) => (le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o));

  const hdrSize = is64 ? 32 : 28;
  const hdr = readRange(fd, 0, hdrSize, fileSize);
  const cpuType = u32(hdr, 4);
  const filetype = u32(hdr, 12);
  const ncmds = Math.min(u32(hdr, 16), 512);
  const sizeofcmds = Math.min(u32(hdr, 20), 2 * 1024 * 1024);

  const cmdBuf = readRange(fd, hdrSize, sizeofcmds, fileSize);
  const segments: BinarySegment[] = [];
  const sections: BinarySection[] = [];
  const dependencies: string[] = [];
  const symbols: BinarySymbol[] = [];
  let symbolsTotal = 0;

  let pos = 0;
  for (let i = 0; i < ncmds && pos + 8 <= cmdBuf.length; i++) {
    const cmd = u32(cmdBuf, pos);
    const cmdsize = u32(cmdBuf, pos + 4);
    if (cmdsize < 8 || pos + cmdsize > cmdBuf.length) break;

    // LC_SEGMENT (0x1) or LC_SEGMENT_64 (0x19)
    if (cmd === 0x1 || cmd === 0x19) {
      const segName = readCString(cmdBuf, pos + 8, 16);
      const vmaddr = cmd === 0x19 ? u64(cmdBuf, pos + 24) : BigInt(u32(cmdBuf, pos + 24));
      const vmsize = cmd === 0x19 ? Number(u64(cmdBuf, pos + 32)) : u32(cmdBuf, pos + 28);
      const fileoff = cmd === 0x19 ? Number(u64(cmdBuf, pos + 40)) : u32(cmdBuf, pos + 32);
      const filesize = cmd === 0x19 ? Number(u64(cmdBuf, pos + 48)) : u32(cmdBuf, pos + 36);
      const nsects = Math.min(u32(cmdBuf, cmd === 0x19 ? pos + 64 : pos + 48), 128);
      segments.push({
        name: segName,
        type: cmd === 0x19 ? "LC_SEGMENT_64" : "LC_SEGMENT",
        virtualAddress: `0x${vmaddr.toString(16)}`,
        fileOffset: fileoff,
        fileSize: filesize,
        virtualSize: vmsize,
        flags: [],
      });

      const sectStart = pos + (cmd === 0x19 ? 72 : 56);
      const sectSize = cmd === 0x19 ? 80 : 68;
      for (let s = 0; s < nsects; s++) {
        const so = sectStart + s * sectSize;
        if (so + sectSize > pos + cmdsize) break;
        const sName = readCString(cmdBuf, so, 16);
        const sAddr = cmd === 0x19 ? u64(cmdBuf, so + 32) : BigInt(u32(cmdBuf, so + 32));
        const sSize = cmd === 0x19 ? Number(u64(cmdBuf, so + 40)) : u32(cmdBuf, so + 36);
        const sOff = u32(cmdBuf, cmd === 0x19 ? so + 48 : so + 40);
        sections.push({
          name: `${segName}.${sName}`,
          type: "MACHO_SECTION",
          virtualAddress: `0x${sAddr.toString(16)}`,
          fileOffset: sOff,
          size: sSize,
          flags: [],
          entropy: null,
        });
      }
    } else if (cmd === 0x0c || cmd === 0x18 || cmd === 0x8000001f) {
      // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB
      if (cmdsize >= 24) {
        const strOff = u32(cmdBuf, pos + 8);
        const dep = readCString(cmdBuf, pos + strOff, 256);
        if (dep && !dependencies.includes(dep)) dependencies.push(dep);
      }
    } else if (cmd === 0x02 && cmdsize >= 24) {
      // LC_SYMTAB
      const symoff = u32(cmdBuf, pos + 8);
      const nsyms = Math.min(u32(cmdBuf, pos + 12), 20_000);
      const stroff = u32(cmdBuf, pos + 16);
      const strsize = Math.min(u32(cmdBuf, pos + 20), 4 * 1024 * 1024);
      symbolsTotal += nsyms;
      const nlistSize = is64 ? 16 : 12;
      const strBuf = readRange(fd, stroff, strsize, fileSize);
      const symBuf = readRange(fd, symoff, nsyms * nlistSize, fileSize);
      for (let s = 0; s < nsyms && symbols.length < 400; s++) {
        const o = s * nlistSize;
        if (o + nlistSize > symBuf.length) break;
        const nStrx = u32(symBuf, o);
        const nValue = is64 ? u64(symBuf, o + 8) : BigInt(u32(symBuf, o + 8));
        const name = readCString(strBuf, nStrx);
        if (!name) continue;
        symbols.push({
          name,
          address: `0x${nValue.toString(16)}`,
          size: 0,
          type: "SYMTAB",
          binding: "GLOBAL",
          source: "macho-symtab",
        });
      }
    }

    pos += cmdsize;
  }

  return {
    architecture: CPU_TYPES[cpuType] ?? `CPU_0x${cpuType.toString(16)}`,
    bits: is64 ? 64 : 32,
    endianness: le ? "little" : "big",
    fileType: FILE_TYPES[filetype] ?? `Mach-O (${filetype})`,
    headerFields: [
      { label: "Format", value: is64 ? "Mach-O 64-bit" : "Mach-O 32-bit" },
      { label: "Endianness", value: le ? "Little-endian" : "Big-endian" },
      { label: "CPU Type", value: CPU_TYPES[cpuType] ?? String(cpuType) },
      { label: "File Type", value: FILE_TYPES[filetype] ?? String(filetype) },
      { label: "Load Commands", value: String(ncmds) },
    ],
    sections,
    segments,
    dependencies,
    symbols,
    symbolsTotal,
  };
}
