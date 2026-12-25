import { parseStringPool } from "./axml-parser.js";

const RES_TABLE_TYPE = 0x0002;
const RES_STRING_POOL_TYPE = 0x0001;
const RES_TABLE_PACKAGE_TYPE = 0x0200;
const RES_TABLE_TYPE_TYPE = 0x0201;

export interface ArscIndex {
  resolvedStrings: Map<number, string>;
  resolvedFiles: Map<number, string>;
}

/**
 * Lightweight, bounds-checked Android resources.arsc resolver.
 * Maps resource IDs (0x7fXXXXXX) to default string values (app name) and file paths (icons / XML configs).
 */
export function parseArsc(buf: Buffer): ArscIndex {
  const resolvedStrings = new Map<number, string>();
  const resolvedFiles = new Map<number, string>();

  if (buf.length < 12 || buf.readUInt16LE(0) !== RES_TABLE_TYPE) {
    return { resolvedStrings, resolvedFiles };
  }

  const headerSize = buf.readUInt16LE(2);
  const totalSize = Math.min(buf.length, buf.readUInt32LE(4));
  let pos = headerSize;
  let globalStrings: string[] = [];
  let iterations = 0;

  while (pos + 8 <= totalSize && iterations < 50_000) {
    iterations++;
    const chunkType = buf.readUInt16LE(pos);
    const chunkHeaderSize = buf.readUInt16LE(pos + 2);
    const chunkSize = buf.readUInt32LE(pos + 4);
    if (chunkSize < 8 || pos + chunkSize > totalSize) break;

    if (chunkType === RES_STRING_POOL_TYPE && globalStrings.length === 0) {
      try {
        globalStrings = parseStringPool(buf, pos).strings;
      } catch {
        // Leave global strings empty if malformed
      }
    } else if (chunkType === RES_TABLE_PACKAGE_TYPE && globalStrings.length > 0 && chunkHeaderSize >= 284) {
      const packageId = buf.readUInt32LE(pos + 8);
      let pkgPos = pos + chunkHeaderSize;
      const pkgEnd = pos + chunkSize;

      while (pkgPos + 8 <= pkgEnd) {
        const subType = buf.readUInt16LE(pkgPos);
        const subHeaderSize = buf.readUInt16LE(pkgPos + 2);
        const subSize = buf.readUInt32LE(pkgPos + 4);
        if (subSize < 8 || pkgPos + subSize > pkgEnd) break;

        if (subType === RES_TABLE_TYPE_TYPE && subHeaderSize >= 20) {
          const typeId = buf[pkgPos + 8] ?? 0;
          const entryCount = buf.readUInt32LE(pkgPos + 12);
          const entriesStart = buf.readUInt32LE(pkgPos + 16);
          const offsetsBase = pkgPos + subHeaderSize;
          const dataBase = pkgPos + entriesStart;

          const safeCount = Math.min(entryCount, 20_000);
          for (let i = 0; i < safeCount; i++) {
            const offPos = offsetsBase + i * 4;
            if (offPos + 4 > pkgPos + subSize) break;
            const entryRel = buf.readUInt32LE(offPos);
            if (entryRel === 0xffffffff) continue;

            const ePos = dataBase + entryRel;
            if (ePos + 16 > pkgPos + subSize) continue;
            const entrySize = buf.readUInt16LE(ePos);
            const entryFlags = buf.readUInt16LE(ePos + 2);
            if ((entryFlags & 0x0001) !== 0) continue; // skip complex/bag entries

            const valPos = ePos + entrySize;
            if (valPos + 8 > pkgPos + subSize) continue;
            const valType = buf[valPos + 3] ?? 0;
            const valData = buf.readUInt32LE(valPos + 4);

            if (valType === 0x03 && valData < globalStrings.length) {
              const resId = ((packageId & 0xff) << 24) | ((typeId & 0xff) << 16) | (i & 0xffff);
              const str = globalStrings[valData];
              if (!resolvedStrings.has(resId)) {
                resolvedStrings.set(resId, str);
              }
              if (/^res\/.+\.(png|webp|jpg|jpeg|xml)$/i.test(str)) {
                // Prefer higher-density/non-v26 bitmap icons when available
                const prev = resolvedFiles.get(resId);
                if (!prev || (/\.(png|webp)$/i.test(str) && !/\.(png|webp)$/i.test(prev))) {
                  resolvedFiles.set(resId, str);
                }
              }
            }
          }
        }

        pkgPos += subSize;
      }
    }

    pos += chunkSize;
  }

  return { resolvedStrings, resolvedFiles };
}

export function resolveResourceRef(raw: string | null, index: ArscIndex | null, kind: "string" | "file"): string | null {
  if (!raw) return null;
  if (!raw.startsWith("@0x")) return raw;
  if (!index) return raw;
  const num = Number.parseInt(raw.slice(1), 16);
  if (!Number.isFinite(num)) return raw;
  const map = kind === "file" ? index.resolvedFiles : index.resolvedStrings;
  return map.get(num) ?? raw;
}
