import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { analyzeBinaryFile, compareBinaryMetadata, readHexWindow } from "../dist/binary/binary-engine.js";

// Build a minimal real ELF64 x86_64 executable with .shstrtab, .text, .dynstr, .dynsym, .dynamic (DT_NEEDED)
function buildTestElf64(depName = "libc.so.6") {
  const shstr = Buffer.from("\0.shstrtab\0.text\0.dynstr\0.dynsym\0.dynamic\0", "ascii");
  const dynstr = Buffer.from(`\0${depName}\0xray_init\0`, "ascii");
  const text = Buffer.from("\x55\x48\x89\xe5hello_xray_elf\x00\xc3", "latin1");

  // One symbol in .dynsym (24 bytes per Elf64_Sym)
  const dynsym = Buffer.alloc(48); // null + 1 symbol
  dynsym.writeUInt32LE(1 + depName.length + 1, 24); // st_name -> "xray_init"
  dynsym[24 + 4] = (1 << 4) | 2; // GLOBAL FUNC
  dynsym.writeBigUInt64LE(0x401000n, 24 + 8);
  dynsym.writeBigUInt64LE(BigInt(text.length), 24 + 16);

  // .dynamic: DT_NEEDED -> depName, then DT_NULL
  const dynamic = Buffer.alloc(32);
  dynamic.writeBigUInt64LE(1n, 0); // DT_NEEDED
  dynamic.writeBigUInt64LE(1n, 8); // offset of depName
  dynamic.writeBigUInt64LE(0n, 16); // DT_NULL

  const phOff = 64;
  const phSize = 56;
  const shOff = phOff + phSize;
  const shCount = 6; // null + shstrtab + text + dynstr + dynsym + dynamic
  const dataStart = shOff + shCount * 64;

  const shstrOff = dataStart;
  const textOff = shstrOff + shstr.length;
  const dynstrOff = textOff + text.length;
  const dynsymOff = dynstrOff + dynstr.length;
  const dynamicOff = dynsymOff + dynsym.length;
  const total = dynamicOff + dynamic.length;

  const buf = Buffer.alloc(total);
  // ELF64 header
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x401000n, 24); // entry
  buf.writeBigUInt64LE(BigInt(phOff), 32);
  buf.writeBigUInt64LE(BigInt(shOff), 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(phSize, 54);
  buf.writeUInt16LE(1, 56);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(shCount, 60);
  buf.writeUInt16LE(1, 62); // shstrndx = 1

  // 1 PT_LOAD segment
  buf.writeUInt32LE(1, phOff);
  buf.writeUInt32LE(5, phOff + 4); // R+X
  buf.writeBigUInt64LE(BigInt(textOff), phOff + 8);
  buf.writeBigUInt64LE(0x401000n, phOff + 16);
  buf.writeBigUInt64LE(BigInt(text.length), phOff + 32);
  buf.writeBigUInt64LE(BigInt(text.length), phOff + 40);

  const writeSh = (idx, nameOff, type, flags, addr, off, size, link, entsize) => {
    const o = shOff + idx * 64;
    buf.writeUInt32LE(nameOff, o);
    buf.writeUInt32LE(type, o + 4);
    buf.writeBigUInt64LE(BigInt(flags), o + 8);
    buf.writeBigUInt64LE(BigInt(addr), o + 16);
    buf.writeBigUInt64LE(BigInt(off), o + 24);
    buf.writeBigUInt64LE(BigInt(size), o + 32);
    buf.writeUInt32LE(link, o + 40);
    buf.writeBigUInt64LE(BigInt(entsize), o + 56);
  };
  writeSh(1, 1, 3, 0, 0, shstrOff, shstr.length, 0, 0);
  writeSh(2, 11, 1, 6, 0x401000, textOff, text.length, 0, 0);
  writeSh(3, 17, 3, 2, 0, dynstrOff, dynstr.length, 0, 0);
  writeSh(4, 25, 11, 2, 0, dynsymOff, dynsym.length, 3, 24);
  writeSh(5, 33, 6, 3, 0, dynamicOff, dynamic.length, 3, 16);

  shstr.copy(buf, shstrOff);
  text.copy(buf, textOff);
  dynstr.copy(buf, dynstrOff);
  dynsym.copy(buf, dynsymOff);
  dynamic.copy(buf, dynamicOff);
  return buf;
}

// Build minimal Mach-O 64 ARM64 header with 1 LC_LOAD_DYLIB
function buildTestMachO64() {
  const dylib = Buffer.from("/usr/lib/libSystem.B.dylib\0", "ascii");
  const cmdSize = Math.ceil((24 + dylib.length) / 8) * 8;
  const buf = Buffer.alloc(32 + cmdSize);
  buf.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  buf.writeUInt32LE(0x0100000c, 4); // ARM64
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(cmdSize, 20);
  buf.writeUInt32LE(0x0c, 32); // LC_LOAD_DYLIB
  buf.writeUInt32LE(cmdSize, 36);
  buf.writeUInt32LE(24, 40);
  dylib.copy(buf, 32 + 24);
  return buf;
}

const dir = mkdtempSync(join(tmpdir(), "xray-bin-test-"));
try {
  // 1. ELF64 test
  const elf1Path = join(dir, "libxray-v1.so");
  const elf2Path = join(dir, "libxray-v2.so");
  writeFileSync(elf1Path, buildTestElf64("libc.so.6"));
  writeFileSync(elf2Path, buildTestElf64("libssl.so.3"));

  const r1 = analyzeBinaryFile(elf1Path, "libxray-v1.so");
  const r2 = analyzeBinaryFile(elf2Path, "libxray-v2.so");
  assert.equal(r1.format, "elf");
  assert.equal(r1.architecture, "x86_64 (AMD64)");
  assert.equal(r1.bits, 64);
  assert.ok(r1.sections.some((s) => s.name === ".text"));
  assert.ok(r1.segments.some((s) => s.type === "PT_LOAD"));
  assert.ok(r1.symbols.some((s) => s.name === "xray_init"));
  assert.deepEqual(r1.dependencies, ["libc.so.6"]);
  assert.ok(r1.strings.some((s) => s.value.includes("hello_xray_elf")));

  // 2. Hex window test
  const hex = readHexWindow(r1.id, elf1Path, 0, 64);
  assert.equal(hex.rows[0].hex[0], "7f");
  assert.equal(hex.rows[0].hex[1], "45");
  assert.equal(hex.rows[0].hex[2], "4c");
  assert.equal(hex.rows[0].hex[3], "46");

  // 3. Binary compare test
  const cmp = compareBinaryMetadata(r1, r2);
  assert.equal(cmp.sha256Match, false);
  assert.equal(cmp.archMatch, true);
  assert.deepEqual(cmp.depsAdded, ["libssl.so.3"]);
  assert.deepEqual(cmp.depsRemoved, ["libc.so.6"]);

  // 4. Mach-O 64 test
  const machoPath = join(dir, "sample-arm64");
  writeFileSync(machoPath, buildTestMachO64());
  const rm = analyzeBinaryFile(machoPath, "sample-arm64");
  assert.equal(rm.format, "macho");
  assert.equal(rm.architecture, "ARM64");
  assert.deepEqual(rm.dependencies, ["/usr/lib/libSystem.B.dylib"]);

  // 5. Real Windows PE test (node.exe itself, read-only!)
  const peRes = analyzeBinaryFile(process.execPath, "node.exe");
  assert.equal(peRes.format, "pe");
  assert.equal(peRes.bits, 64);
  assert.ok(peRes.sections.length > 0);
  assert.ok(peRes.dependencies.length > 0);

  console.log("PASS: All Binary Intelligence Engine tests passed!");
  console.log(`  ELF64: arch=${r1.architecture}, sections=${r1.sections.length}, segments=${r1.segments.length}, symbols=${r1.symbolsTotal}, deps=${r1.dependencies.join(",")}`);
  console.log(`  Mach-O 64: arch=${rm.architecture}, deps=${rm.dependencies.join(",")}`);
  console.log(`  PE32+ (node.exe read-only): arch=${peRes.architecture}, sections=${peRes.sections.length}, DLLs=${peRes.dependencies.length}, exports=${peRes.exports.length}`);
  console.log(`  Hex Window: first magic=${hex.rows[0].hex.slice(0, 4).join(" ")}`);
  console.log(`  Compare: depsAdded=${cmp.depsAdded.join(",")}, depsRemoved=${cmp.depsRemoved.join(",")}`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
