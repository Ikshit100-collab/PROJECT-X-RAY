import { readSync } from "node:fs";
import type {
  BinaryImportEntry,
  BinaryRelocation,
  BinarySection,
  BinarySymbol,
} from "./types.js";

const PE_MACHINES: Record<number, string> = {
  0x014c: "x86 (i386)",
  0x8664: "x86_64 (AMD64)",
  0x01c0: "ARM",
  0x01c4: "ARMv7 Thumb-2",
  0xaa64: "ARM64 (AArch64)",
};

const SUBSYSTEMS: Record<number, string> = {
  1: "Native",
  2: "Windows GUI",
  3: "Windows Console (CUI)",
  7: "POSIX CUI",
  9: "Windows CE",
  10: "EFI Application",
};

function readRange(fd: number, offset: number, length: number, fileSize: number): Buffer {
  if (offset < 0 || length <= 0 || offset >= fileSize) return Buffer.alloc(0);
  const clamped = Math.min(length, fileSize - offset);
  const buf = Buffer.allocUnsafe(clamped);
  const n = readSync(fd, buf, 0, clamped, offset);
  return n === clamped ? buf : buf.subarray(0, n);
}

function readCStringAt(fd: number, offset: number, fileSize: number): string {
  const b = readRange(fd, offset, 256, fileSize);
  let end = 0;
  while (end < b.length && b[end] !== 0) end++;
  return b.subarray(0, end).toString("utf8");
}

function sectionFlags(c: number): string[] {
  const out: string[] = [];
  if (c & 0x40000000) out.push("R");
  if (c & 0x80000000) out.push("W");
  if (c & 0x20000000) out.push("X");
  if (c & 0x00000020) out.push("CODE");
  if (c & 0x00000040) out.push("DATA");
  return out;
}

export interface ParsedPe {
  architecture: string;
  bits: 32 | 64;
  endianness: "little";
  entryPoint: string;
  fileType: string;
  headerFields: Array<{ label: string; value: string }>;
  sections: BinarySection[];
  imports: BinaryImportEntry[];
  exports: string[];
  symbols: BinarySymbol[];
  dependencies: string[];
  relocations: BinaryRelocation[];
  relocationsTotal: number;
}

export function parsePe(fd: number, fileSize: number): ParsedPe {
  const dos = readRange(fd, 0, 64, fileSize);
  const peOffset = dos.readUInt32LE(0x3c);
  const sig = readRange(fd, peOffset, 24, fileSize);
  if (sig.length < 24 || sig.subarray(0, 4).toString("ascii") !== "PE\0\0") {
    throw new Error("Invalid PE signature (expected PE\\0\\0).");
  }

  const machine = sig.readUInt16LE(4);
  const numSections = Math.min(sig.readUInt16LE(6), 128);
  const timestamp = sig.readUInt32LE(8);
  const optHeaderSize = sig.readUInt16LE(20);
  const characteristics = sig.readUInt16LE(22);

  const opt = readRange(fd, peOffset + 24, Math.min(optHeaderSize, 512), fileSize);
  const magic = opt.length >= 2 ? opt.readUInt16LE(0) : 0;
  const is64 = magic === 0x020b;
  const bits: 32 | 64 = is64 ? 64 : 32;

  const entryRva = opt.length >= 20 ? opt.readUInt32LE(16) : 0;
  const imageBase = is64 && opt.length >= 32 ? opt.readBigUInt64LE(24) : opt.length >= 32 ? BigInt(opt.readUInt32LE(28)) : 0n;
  const subsystem = opt.length >= 70 ? opt.readUInt16LE(68) : 0;
  const dllChars = opt.length >= 72 ? opt.readUInt16LE(70) : 0;
  const dataDirOff = is64 ? 112 : 96;

  const getDataDir = (index: number): { rva: number; size: number } => {
    const o = dataDirOff + index * 8;
    if (o + 8 > opt.length) return { rva: 0, size: 0 };
    return { rva: opt.readUInt32LE(o), size: opt.readUInt32LE(o + 4) };
  };

  // Sections table
  const secOff = peOffset + 24 + optHeaderSize;
  const secBuf = readRange(fd, secOff, numSections * 40, fileSize);
  const rawSecs: Array<{ name: string; vaddr: number; vsize: number; rawPtr: number; rawSize: number; chars: number }> = [];
  for (let i = 0; i < numSections; i++) {
    const o = i * 40;
    if (o + 40 > secBuf.length) break;
    let nameEnd = o;
    while (nameEnd < o + 8 && secBuf[nameEnd] !== 0) nameEnd++;
    rawSecs.push({
      name: secBuf.subarray(o, nameEnd).toString("utf8") || `(sec_${i})`,
      vsize: secBuf.readUInt32LE(o + 8),
      vaddr: secBuf.readUInt32LE(o + 12),
      rawSize: secBuf.readUInt32LE(o + 16),
      rawPtr: secBuf.readUInt32LE(o + 20),
      chars: secBuf.readUInt32LE(o + 36),
    });
  }

  const rvaToOffset = (rva: number): number | null => {
    if (rva === 0) return null;
    for (const s of rawSecs) {
      const span = Math.max(s.vsize, s.rawSize);
      if (rva >= s.vaddr && rva < s.vaddr + span) {
        const off = s.rawPtr + (rva - s.vaddr);
        return off < fileSize ? off : null;
      }
    }
    return null;
  };

  const sections: BinarySection[] = rawSecs.map((s) => ({
    name: s.name,
    type: s.chars & 0x20 ? "CODE" : s.chars & 0x40 ? "INITIALIZED_DATA" : "SECTION",
    virtualAddress: `0x${(imageBase + BigInt(s.vaddr)).toString(16)}`,
    fileOffset: s.rawPtr,
    size: s.rawSize,
    flags: sectionFlags(s.chars),
    entropy: null,
  }));

  // Imports (Data Directory #1)
  const imports: BinaryImportEntry[] = [];
  const dependencies: string[] = [];
  const impDir = getDataDir(1);
  const impOff = rvaToOffset(impDir.rva);
  if (impOff !== null && impDir.size > 0) {
    for (let i = 0; i < 256; i++) {
      const d = readRange(fd, impOff + i * 20, 20, fileSize);
      if (d.length < 20) break;
      const origFirstThunk = d.readUInt32LE(0);
      const nameRva = d.readUInt32LE(12);
      const firstThunk = d.readUInt32LE(16);
      if (nameRva === 0 && origFirstThunk === 0 && firstThunk === 0) break;
      const nameOff = rvaToOffset(nameRva);
      const dllName = nameOff !== null ? readCStringAt(fd, nameOff, fileSize) : "(unknown)";
      if (dllName && !dependencies.includes(dllName)) dependencies.push(dllName);

      const thunkRva = origFirstThunk || firstThunk;
      const thunkOff = rvaToOffset(thunkRva);
      const funcs: string[] = [];
      if (thunkOff !== null) {
        const step = is64 ? 8 : 4;
        for (let t = 0; t < 200; t++) {
          const tb = readRange(fd, thunkOff + t * step, step, fileSize);
          if (tb.length < step) break;
          if (is64) {
            const val = tb.readBigUInt64LE(0);
            if (val === 0n) break;
            if ((val & (1n << 63n)) !== 0n) {
              funcs.push(`#${String(val & 0xffffn)}`);
            } else {
              const fnOff = rvaToOffset(Number(val));
              if (fnOff !== null) funcs.push(readCStringAt(fd, fnOff + 2, fileSize));
            }
          } else {
            const val = tb.readUInt32LE(0);
            if (val === 0) break;
            if ((val & 0x80000000) !== 0) {
              funcs.push(`#${val & 0xffff}`);
            } else {
              const fnOff = rvaToOffset(val);
              if (fnOff !== null) funcs.push(readCStringAt(fd, fnOff + 2, fileSize));
            }
          }
        }
      }
      imports.push({
        library: dllName,
        symbols: funcs,
        functionCount: funcs.length,
        delayLoad: false,
      });
    }
  }

  // Exports (Data Directory #0)
  const exports: string[] = [];
  const symbols: BinarySymbol[] = [];
  const expDir = getDataDir(0);
  const expOff = rvaToOffset(expDir.rva);
  if (expOff !== null && expDir.size >= 40) {
    const eb = readRange(fd, expOff, 40, fileSize);
    const numNames = Math.min(eb.readUInt32LE(24), 500);
    const namesRva = eb.readUInt32LE(32);
    const namesOff = rvaToOffset(namesRva);
    if (namesOff !== null) {
      const ptrBuf = readRange(fd, namesOff, numNames * 4, fileSize);
      for (let i = 0; i < numNames && (i + 1) * 4 <= ptrBuf.length; i++) {
        const sOff = rvaToOffset(ptrBuf.readUInt32LE(i * 4));
        if (sOff !== null) {
          const name = readCStringAt(fd, sOff, fileSize);
          if (name) {
            exports.push(name);
            symbols.push({
              name,
              address: "export",
              size: 0,
              type: "EXPORT",
              binding: "GLOBAL",
              source: "export",
            });
          }
        }
      }
    }
  }

  // Base relocations (Data Directory #5)
  const relocations: BinaryRelocation[] = [];
  let relocationsTotal = 0;
  const relocDir = getDataDir(5);
  const relocOff = rvaToOffset(relocDir.rva);
  if (relocOff !== null && relocDir.size > 0) {
    let pos = 0;
    const maxPos = Math.min(relocDir.size, 256 * 1024);
    while (pos + 8 <= maxPos) {
      const blk = readRange(fd, relocOff + pos, 8, fileSize);
      if (blk.length < 8) break;
      const pageRva = blk.readUInt32LE(0);
      const blkSize = blk.readUInt32LE(4);
      if (blkSize < 8) break;
      const count = Math.floor((blkSize - 8) / 2);
      relocationsTotal += count;
      if (relocations.length < 200) {
        const entries = readRange(fd, relocOff + pos + 8, Math.min(count, 200 - relocations.length) * 2, fileSize);
        for (let i = 0; i + 2 <= entries.length; i += 2) {
          const val = entries.readUInt16LE(i);
          const type = val >> 12;
          const off = val & 0x0fff;
          if (type === 0) continue;
          relocations.push({
            offset: `0x${(pageRva + off).toString(16)}`,
            type: type === 10 ? "IMAGE_REL_BASED_DIR64" : type === 3 ? "IMAGE_REL_BASED_HIGHLOW" : `TYPE_${type}`,
            symbolName: null,
            section: ".reloc",
          });
        }
      }
      pos += blkSize;
    }
  }

  const isDll = (characteristics & 0x2000) !== 0;
  const hasAslr = (dllChars & 0x0040) !== 0;
  const hasNx = (dllChars & 0x0100) !== 0;
  const hasCfg = (dllChars & 0x4000) !== 0;

  return {
    architecture: PE_MACHINES[machine] ?? `Unknown (0x${machine.toString(16)})`,
    bits,
    endianness: "little",
    entryPoint: `0x${(imageBase + BigInt(entryRva)).toString(16)}`,
    fileType: isDll ? "PE DLL (Dynamic Library)" : "PE Executable",
    headerFields: [
      { label: "Format", value: is64 ? "PE32+ (64-bit)" : "PE32 (32-bit)" },
      { label: "Machine", value: PE_MACHINES[machine] ?? String(machine) },
      { label: "Subsystem", value: SUBSYSTEMS[subsystem] ?? String(subsystem) },
      { label: "Image Base", value: `0x${imageBase.toString(16)}` },
      { label: "Entry Point", value: `0x${(imageBase + BigInt(entryRva)).toString(16)}` },
      { label: "Timestamp", value: timestamp ? new Date(timestamp * 1000).toISOString() : "0" },
      { label: "Sections", value: String(numSections) },
      { label: "Hardening Flags", value: [hasAslr ? "ASLR" : "", hasNx ? "DEP/NX" : "", hasCfg ? "CFG" : ""].filter(Boolean).join(", ") || "None declared" },
    ],
    sections,
    imports,
    exports,
    symbols,
    dependencies,
    relocations,
    relocationsTotal,
  };
}
