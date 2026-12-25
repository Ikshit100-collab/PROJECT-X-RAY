import { readSync } from "node:fs";
import type {
  BinaryRelocation,
  BinarySection,
  BinarySegment,
  BinarySymbol,
} from "./types.js";

const ELF_MACHINES: Record<number, string> = {
  2: "SPARC",
  3: "x86 (i386)",
  8: "MIPS",
  20: "PowerPC",
  21: "PowerPC64",
  40: "ARM (32-bit)",
  42: "SuperH",
  50: "IA-64",
  62: "x86_64 (AMD64)",
  183: "ARM64 (AArch64)",
  243: "RISC-V",
  247: "eBPF",
};

const ELF_TYPES: Record<number, string> = {
  0: "ET_NONE",
  1: "ET_REL (Relocatable)",
  2: "ET_EXEC (Executable)",
  3: "ET_DYN (Shared Object / PIE)",
  4: "ET_CORE (Core Dump)",
};

const SH_TYPES: Record<number, string> = {
  0: "NULL",
  1: "PROGBITS",
  2: "SYMTAB",
  3: "STRTAB",
  4: "RELA",
  5: "HASH",
  6: "DYNAMIC",
  7: "NOTE",
  8: "NOBITS",
  9: "REL",
  11: "DYNSYM",
  14: "INIT_ARRAY",
  15: "FINI_ARRAY",
  0x6ffffff6: "GNU_HASH",
  0x6fffffff: "GNU_VERSYM",
  0x6ffffffe: "GNU_VERNEED",
};

const PH_TYPES: Record<number, string> = {
  0: "PT_NULL",
  1: "PT_LOAD",
  2: "PT_DYNAMIC",
  3: "PT_INTERP",
  4: "PT_NOTE",
  6: "PT_PHDR",
  7: "PT_TLS",
  0x6474e550: "PT_GNU_EH_FRAME",
  0x6474e551: "PT_GNU_STACK",
  0x6474e552: "PT_GNU_RELRO",
};

function readRange(fd: number, offset: number, length: number, fileSize: number): Buffer {
  if (offset < 0 || length <= 0 || offset >= fileSize) return Buffer.alloc(0);
  const clamped = Math.min(length, fileSize - offset);
  const buf = Buffer.allocUnsafe(clamped);
  const n = readSync(fd, buf, 0, clamped, offset);
  return n === clamped ? buf : buf.subarray(0, n);
}

function readCString(buf: Buffer, offset: number): string {
  if (offset < 0 || offset >= buf.length) return "";
  let end = offset;
  const max = Math.min(buf.length, offset + 256);
  while (end < max && buf[end] !== 0) end++;
  return buf.subarray(offset, end).toString("utf8");
}

function formatHex(v: bigint | number, bits: 32 | 64): string {
  const b = typeof v === "bigint" ? v : BigInt(v >>> 0);
  return `0x${b.toString(16).padStart(bits === 64 ? 12 : 8, "0")}`;
}

function shFlags(f: bigint): string[] {
  const out: string[] = [];
  if (f & 1n) out.push("W");
  if (f & 2n) out.push("A");
  if (f & 4n) out.push("X");
  if (f & 0x10n) out.push("M");
  if (f & 0x20n) out.push("S");
  return out;
}

function phFlags(f: number): string[] {
  const out: string[] = [];
  if (f & 4) out.push("R");
  if (f & 2) out.push("W");
  if (f & 1) out.push("X");
  return out;
}

export interface ParsedElf {
  architecture: string;
  bits: 32 | 64;
  endianness: "little" | "big";
  entryPoint: string;
  fileType: string;
  headerFields: Array<{ label: string; value: string }>;
  sections: BinarySection[];
  segments: BinarySegment[];
  symbols: BinarySymbol[];
  symbolsTotal: number;
  dependencies: string[];
  relocations: BinaryRelocation[];
  relocationsTotal: number;
}

export function parseElf(fd: number, fileSize: number): ParsedElf {
  const ident = readRange(fd, 0, 64, fileSize);
  const eiClass = ident[4]; // 1=32, 2=64
  const eiData = ident[5]; // 1=LE, 2=BE
  const bits: 32 | 64 = eiClass === 2 ? 64 : 32;
  const le = eiData !== 2;

  const u16 = (b: Buffer, o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o));
  const u32 = (b: Buffer, o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
  const u64 = (b: Buffer, o: number) => (le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o));

  const eType = u16(ident, 16);
  const eMachine = u16(ident, 18);
  const eVersion = u32(ident, 20);
  const eEntry = bits === 64 ? u64(ident, 24) : BigInt(u32(ident, 24));
  const ePhoff = bits === 64 ? Number(u64(ident, 32)) : u32(ident, 28);
  const eShoff = bits === 64 ? Number(u64(ident, 40)) : u32(ident, 32);
  const ePhentsize = bits === 64 ? u16(ident, 54) : u16(ident, 42);
  const ePhnum = bits === 64 ? u16(ident, 56) : u16(ident, 44);
  const eShentsize = bits === 64 ? u16(ident, 58) : u16(ident, 46);
  const eShnum = bits === 64 ? u16(ident, 60) : u16(ident, 48);
  const eShstrndx = bits === 64 ? u16(ident, 62) : u16(ident, 50);

  // Program headers (Segments)
  const segments: BinarySegment[] = [];
  const safePhnum = Math.min(ePhnum, 128);
  if (ePhoff > 0 && ePhentsize >= 32) {
    const phBuf = readRange(fd, ePhoff, safePhnum * ePhentsize, fileSize);
    for (let i = 0; i < safePhnum; i++) {
      const o = i * ePhentsize;
      if (o + (bits === 64 ? 56 : 32) > phBuf.length) break;
      const pType = u32(phBuf, o);
      const flags = bits === 64 ? u32(phBuf, o + 4) : u32(phBuf, o + 24);
      const offset = bits === 64 ? Number(u64(phBuf, o + 8)) : u32(phBuf, o + 4);
      const vaddr = bits === 64 ? u64(phBuf, o + 16) : BigInt(u32(phBuf, o + 8));
      const filesz = bits === 64 ? Number(u64(phBuf, o + 32)) : u32(phBuf, o + 16);
      const memsz = bits === 64 ? Number(u64(phBuf, o + 40)) : u32(phBuf, o + 20);
      const typeName = PH_TYPES[pType] ?? `0x${pType.toString(16)}`;
      segments.push({
        name: typeName,
        type: typeName,
        virtualAddress: formatHex(vaddr, bits),
        fileOffset: offset,
        fileSize: filesz,
        virtualSize: memsz,
        flags: phFlags(flags),
      });
    }
  }

  // Section headers
  interface RawSec {
    nameIdx: number;
    type: number;
    flags: bigint;
    addr: bigint;
    offset: number;
    size: number;
    link: number;
    entsize: number;
    name: string;
  }
  const rawSections: RawSec[] = [];
  const safeShnum = Math.min(eShnum, 256);
  if (eShoff > 0 && eShentsize >= 40) {
    const shBuf = readRange(fd, eShoff, safeShnum * eShentsize, fileSize);
    for (let i = 0; i < safeShnum; i++) {
      const o = i * eShentsize;
      if (o + (bits === 64 ? 64 : 40) > shBuf.length) break;
      rawSections.push({
        nameIdx: u32(shBuf, o),
        type: u32(shBuf, o + 4),
        flags: bits === 64 ? u64(shBuf, o + 8) : BigInt(u32(shBuf, o + 8)),
        addr: bits === 64 ? u64(shBuf, o + 16) : BigInt(u32(shBuf, o + 12)),
        offset: bits === 64 ? Number(u64(shBuf, o + 24)) : u32(shBuf, o + 16),
        size: bits === 64 ? Number(u64(shBuf, o + 32)) : u32(shBuf, o + 20),
        link: bits === 64 ? u32(shBuf, o + 40) : u32(shBuf, o + 24),
        entsize: bits === 64 ? Number(u64(shBuf, o + 56)) : u32(shBuf, o + 36),
        name: "",
      });
    }
  }

  // Resolve section names via shstrtab
  const shstrSec = eShstrndx < rawSections.length ? rawSections[eShstrndx] : null;
  const shstrBuf =
    shstrSec && shstrSec.size > 0 && shstrSec.size <= 2 * 1024 * 1024
      ? readRange(fd, shstrSec.offset, shstrSec.size, fileSize)
      : Buffer.alloc(0);

  for (const s of rawSections) {
    s.name = shstrBuf.length > 0 ? readCString(shstrBuf, s.nameIdx) : "";
  }

  const sections: BinarySection[] = rawSections
    .filter((s, i) => i !== 0 || s.name)
    .map((s) => ({
      name: s.name || "(unnamed)",
      type: SH_TYPES[s.type] ?? `0x${s.type.toString(16)}`,
      virtualAddress: formatHex(s.addr, bits),
      fileOffset: s.offset,
      size: s.size,
      flags: shFlags(s.flags),
      entropy: null,
    }));

  // Symbols (SHT_SYMTAB & SHT_DYNSYM)
  const symbols: BinarySymbol[] = [];
  let symbolsTotal = 0;
  const symNameBySecAndIdx = new Map<string, string>();
  const BINDING = ["LOCAL", "GLOBAL", "WEAK"];
  const STYPE = ["NOTYPE", "OBJECT", "FUNC", "SECTION", "FILE"];

  for (let sIdx = 0; sIdx < rawSections.length; sIdx++) {
    const sec = rawSections[sIdx];
    if (sec.type !== 2 && sec.type !== 11) continue;
    const entrySize = sec.entsize || (bits === 64 ? 24 : 16);
    if (entrySize <= 0 || sec.size > 8 * 1024 * 1024) continue;
    const strSec = rawSections[sec.link];
    const strBuf =
      strSec && strSec.size <= 4 * 1024 * 1024 ? readRange(fd, strSec.offset, strSec.size, fileSize) : Buffer.alloc(0);
    const symBuf = readRange(fd, sec.offset, sec.size, fileSize);
    const count = Math.floor(symBuf.length / entrySize);
    symbolsTotal += count;

    for (let i = 0; i < count; i++) {
      const o = i * entrySize;
      const stName = u32(symBuf, o);
      const stInfo = bits === 64 ? symBuf[o + 4] : symBuf[o + 12];
      const stValue = bits === 64 ? u64(symBuf, o + 8) : BigInt(u32(symBuf, o + 4));
      const stSize = bits === 64 ? Number(u64(symBuf, o + 16)) : u32(symBuf, o + 8);
      const name = readCString(strBuf, stName);
      if (name) symNameBySecAndIdx.set(`${sIdx}:${i}`, name);
      if (!name || symbols.length >= 600) continue;
      symbols.push({
        name,
        address: formatHex(stValue, bits),
        size: stSize,
        type: STYPE[stInfo & 0xf] ?? `type_${stInfo & 0xf}`,
        binding: BINDING[stInfo >> 4] ?? `bind_${stInfo >> 4}`,
        source: sec.type === 11 ? "dynsym" : "symtab",
      });
    }
  }

  // Dynamic dependencies (DT_NEEDED = 1)
  const dependencies: string[] = [];
  for (const sec of rawSections) {
    if (sec.type !== 6 || sec.size > 2 * 1024 * 1024) continue;
    const strSec = rawSections[sec.link];
    const strBuf =
      strSec && strSec.size <= 4 * 1024 * 1024 ? readRange(fd, strSec.offset, strSec.size, fileSize) : Buffer.alloc(0);
    const dynBuf = readRange(fd, sec.offset, sec.size, fileSize);
    const entrySize = bits === 64 ? 16 : 8;
    const count = Math.floor(dynBuf.length / entrySize);
    for (let i = 0; i < count; i++) {
      const o = i * entrySize;
      const tag = bits === 64 ? Number(u64(dynBuf, o)) : u32(dynBuf, o);
      const val = bits === 64 ? Number(u64(dynBuf, o + 8)) : u32(dynBuf, o + 4);
      if (tag === 0) break;
      if (tag === 1 && strBuf.length > 0) {
        const dep = readCString(strBuf, val);
        if (dep && !dependencies.includes(dep)) dependencies.push(dep);
      }
    }
  }

  // Relocations (SHT_REL = 9, SHT_RELA = 4)
  const relocations: BinaryRelocation[] = [];
  let relocationsTotal = 0;
  for (const sec of rawSections) {
    if (sec.type !== 4 && sec.type !== 9) continue;
    const entrySize = sec.entsize || (sec.type === 4 ? (bits === 64 ? 24 : 12) : bits === 64 ? 16 : 8);
    if (sec.size > 8 * 1024 * 1024 || entrySize <= 0) continue;
    const relBuf = readRange(fd, sec.offset, sec.size, fileSize);
    const count = Math.floor(relBuf.length / entrySize);
    relocationsTotal += count;
    for (let i = 0; i < count && relocations.length < 300; i++) {
      const o = i * entrySize;
      const rOffset = bits === 64 ? u64(relBuf, o) : BigInt(u32(relBuf, o));
      const rInfo = bits === 64 ? u64(relBuf, o + 8) : BigInt(u32(relBuf, o + 4));
      const symIdx = bits === 64 ? Number(rInfo >> 32n) : Number(rInfo >> 8n);
      const rType = bits === 64 ? Number(rInfo & 0xffffffffn) : Number(rInfo & 0xffn);
      relocations.push({
        offset: formatHex(rOffset, bits),
        type: `R_TYPE_${rType}`,
        symbolName: symNameBySecAndIdx.get(`${sec.link}:${symIdx}`) ?? null,
        section: sec.name || null,
      });
    }
  }

  return {
    architecture: ELF_MACHINES[eMachine] ?? `Unknown (0x${eMachine.toString(16)})`,
    bits,
    endianness: le ? "little" : "big",
    entryPoint: formatHex(eEntry, bits),
    fileType: ELF_TYPES[eType] ?? `Unknown (${eType})`,
    headerFields: [
      { label: "Class", value: `ELF${bits}` },
      { label: "Endianness", value: le ? "Little-endian (LSB)" : "Big-endian (MSB)" },
      { label: "Type", value: ELF_TYPES[eType] ?? String(eType) },
      { label: "Machine", value: ELF_MACHINES[eMachine] ?? String(eMachine) },
      { label: "Version", value: String(eVersion) },
      { label: "Entry Point", value: formatHex(eEntry, bits) },
      { label: "Program Headers", value: `${ePhnum} @ offset 0x${ePhoff.toString(16)}` },
      { label: "Section Headers", value: `${eShnum} @ offset 0x${eShoff.toString(16)}` },
    ],
    sections,
    segments,
    symbols,
    symbolsTotal,
    dependencies,
    relocations,
    relocationsTotal,
  };
}
