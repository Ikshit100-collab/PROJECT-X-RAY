import type {
  DexClassSummary,
  DexFieldSummary,
  DexHeaderMetadata,
  DexMethodSummary,
} from "./types.js";

const DEX_MAGIC = "dex\n";

export interface ParsedDex {
  metadata: DexHeaderMetadata;
  strings: string[];
  classes: DexClassSummary[];
  methods: DexMethodSummary[];
  fields: DexFieldSummary[];
  totalClasses: number;
  totalMethods: number;
  totalFields: number;
}

const MAX_STRINGS = 120_000;
const MAX_TYPES = 65_536;
const MAX_PROTOS = 65_536;
const MAX_FIELDS = 65_536;
const MAX_METHODS = 65_536;
const MAX_CLASSES = 32_768;

function readUleb128(buf: Buffer, pos: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let p = pos;
  for (let i = 0; i < 5 && p < buf.length; i++) {
    const byte = buf[p++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result >>> 0, next: p };
}

function readMutf8(buf: Buffer, offset: number): string {
  if (offset <= 0 || offset >= buf.length) return "";
  const { next } = readUleb128(buf, offset);
  let end = next;
  const maxEnd = Math.min(buf.length, next + 1024);
  while (end < maxEnd && buf[end] !== 0) end++;
  return buf.subarray(next, end).toString("utf8");
}

function descriptorToType(desc: string): string {
  if (!desc) return "void";
  let arrDepth = 0;
  let i = 0;
  while (desc[i] === "[") {
    arrDepth++;
    i++;
  }
  const core = desc.slice(i);
  const primitives: Record<string, string> = {
    V: "void",
    Z: "boolean",
    B: "byte",
    S: "short",
    C: "char",
    I: "int",
    J: "long",
    F: "float",
    D: "double",
  };
  let base: string;
  if (primitives[core]) {
    base = primitives[core];
  } else if (core.startsWith("L") && core.endsWith(";")) {
    base = core.slice(1, -1).replace(/\//g, ".");
  } else {
    base = core;
  }
  return arrDepth > 0 ? `${base}${"[]".repeat(arrDepth)}` : base;
}

function splitPackage(className: string): string {
  const idx = className.lastIndexOf(".");
  return idx > 0 ? className.slice(0, idx) : "(default)";
}

function decodeAccessFlags(flags: number): string[] {
  const map: Array<[number, string]> = [
    [0x0001, "public"],
    [0x0002, "private"],
    [0x0004, "protected"],
    [0x0008, "static"],
    [0x0010, "final"],
    [0x0200, "interface"],
    [0x0400, "abstract"],
    [0x1000, "synthetic"],
    [0x2000, "annotation"],
    [0x4000, "enum"],
  ];
  return map.filter(([bit]) => (flags & bit) !== 0).map(([, name]) => name);
}

/**
 * Pure TypeScript, bounds-checked Dalvik Executable (DEX) binary parser.
 * Parses header metadata, strings, type descriptors, method/field prototypes,
 * class definitions, access flags, and inheritance hierarchies offline.
 */
export function parseDexBuffer(buf: Buffer, path: string): ParsedDex {
  if (buf.length < 112) {
    throw new Error(`DEX file '${path}' is too small (${buf.length} bytes < 112 header).`);
  }
  const magic = buf.subarray(0, 4).toString("ascii");
  if (magic !== DEX_MAGIC) {
    throw new Error(`Invalid DEX magic in '${path}': expected 'dex\\n'.`);
  }

  const version = buf.subarray(4, 7).toString("ascii");
  const checksum = buf.readUInt32LE(8).toString(16).padStart(8, "0");
  const signatureSha1Hex = buf.subarray(12, 32).toString("hex");
  const declaredFileSize = buf.readUInt32LE(32);
  const endianTag = `0x${buf.readUInt32LE(40).toString(16)}`;

  const stringIdsSize = buf.readUInt32LE(56);
  const stringIdsOff = buf.readUInt32LE(60);
  const typeIdsSize = buf.readUInt32LE(64);
  const typeIdsOff = buf.readUInt32LE(68);
  const protoIdsSize = buf.readUInt32LE(72);
  const protoIdsOff = buf.readUInt32LE(76);
  const fieldIdsSize = buf.readUInt32LE(80);
  const fieldIdsOff = buf.readUInt32LE(84);
  const methodIdsSize = buf.readUInt32LE(88);
  const methodIdsOff = buf.readUInt32LE(92);
  const classDefsSize = buf.readUInt32LE(96);
  const classDefsOff = buf.readUInt32LE(100);

  const truncated = declaredFileSize > buf.length;

  // 1. String IDs -> MUTF-8 strings
  const safeStrings = Math.min(stringIdsSize, MAX_STRINGS);
  const strings: string[] = new Array(safeStrings);
  for (let i = 0; i < safeStrings; i++) {
    const off = stringIdsOff + i * 4;
    if (off + 4 > buf.length) break;
    const dataOff = buf.readUInt32LE(off);
    strings[i] = readMutf8(buf, dataOff);
  }

  // 2. Type IDs -> descriptors
  const safeTypes = Math.min(typeIdsSize, MAX_TYPES);
  const types: string[] = new Array(safeTypes);
  for (let i = 0; i < safeTypes; i++) {
    const off = typeIdsOff + i * 4;
    if (off + 4 > buf.length) break;
    const strIdx = buf.readUInt32LE(off);
    types[i] = strings[strIdx] ?? "";
  }

  // 3. Proto IDs -> returnType & paramTypes
  const safeProtos = Math.min(protoIdsSize, MAX_PROTOS);
  const protos: Array<{ returnType: string; params: string[] }> = new Array(safeProtos);
  for (let i = 0; i < safeProtos; i++) {
    const off = protoIdsOff + i * 12;
    if (off + 12 > buf.length) break;
    const retIdx = buf.readUInt32LE(off + 4);
    const paramsOff = buf.readUInt32LE(off + 8);
    const params: string[] = [];
    if (paramsOff > 0 && paramsOff + 4 <= buf.length) {
      const pCount = Math.min(32, buf.readUInt32LE(paramsOff));
      for (let j = 0; j < pCount; j++) {
        const pOff = paramsOff + 4 + j * 2;
        if (pOff + 2 > buf.length) break;
        const tIdx = buf.readUInt16LE(pOff);
        params.push(descriptorToType(types[tIdx] ?? ""));
      }
    }
    protos[i] = {
      returnType: descriptorToType(types[retIdx] ?? "V"),
      params,
    };
  }

  // 4. Field IDs
  const safeFields = Math.min(fieldIdsSize, MAX_FIELDS);
  const fields: DexFieldSummary[] = [];
  for (let i = 0; i < safeFields; i++) {
    const off = fieldIdsOff + i * 8;
    if (off + 8 > buf.length) break;
    const classIdx = buf.readUInt16LE(off);
    const typeIdx = buf.readUInt16LE(off + 2);
    const nameIdx = buf.readUInt32LE(off + 4);
    const className = descriptorToType(types[classIdx] ?? "");
    const fieldName = strings[nameIdx] ?? "";
    const fieldType = descriptorToType(types[typeIdx] ?? "");
    if (className && fieldName) {
      fields.push({ className, name: fieldName, type: fieldType, dexPath: path });
    }
  }

  // 5. Method IDs
  const safeMethods = Math.min(methodIdsSize, MAX_METHODS);
  const methods: DexMethodSummary[] = [];
  for (let i = 0; i < safeMethods; i++) {
    const off = methodIdsOff + i * 8;
    if (off + 8 > buf.length) break;
    const classIdx = buf.readUInt16LE(off);
    const protoIdx = buf.readUInt16LE(off + 2);
    const nameIdx = buf.readUInt32LE(off + 4);
    const className = descriptorToType(types[classIdx] ?? "");
    const methodName = strings[nameIdx] ?? "";
    const proto = protos[protoIdx] ?? { returnType: "void", params: [] };
    if (className && methodName) {
      methods.push({
        className,
        name: methodName,
        returnType: proto.returnType,
        parameterTypes: proto.params,
        signature: `${proto.returnType} ${className}.${methodName}(${proto.params.join(", ")})`,
        dexPath: path,
      });
    }
  }

  // 6. Class Defs (package, superclass, interfaces, flags, source file)
  const safeClasses = Math.min(classDefsSize, MAX_CLASSES);
  const classes: DexClassSummary[] = [];
  for (let i = 0; i < safeClasses; i++) {
    const off = classDefsOff + i * 32;
    if (off + 32 > buf.length) break;
    const classIdx = buf.readUInt32LE(off);
    const accessFlagsNum = buf.readUInt32LE(off + 4);
    const superIdx = buf.readUInt32LE(off + 8);
    const interfacesOff = buf.readUInt32LE(off + 12);
    const sourceFileIdx = buf.readUInt32LE(off + 16);

    const descriptor = types[classIdx] ?? "";
    const className = descriptorToType(descriptor);
    const packageName = splitPackage(className);
    const superClass = superIdx !== 0xffffffff && superIdx < types.length ? descriptorToType(types[superIdx]) : null;
    const sourceFile = sourceFileIdx !== 0xffffffff && sourceFileIdx < strings.length ? strings[sourceFileIdx] : null;

    const interfaces: string[] = [];
    if (interfacesOff > 0 && interfacesOff + 4 <= buf.length) {
      const iCount = Math.min(64, buf.readUInt32LE(interfacesOff));
      for (let j = 0; j < iCount; j++) {
        const iOff = interfacesOff + 4 + j * 2;
        if (iOff + 2 > buf.length) break;
        const tIdx = buf.readUInt16LE(iOff);
        if (tIdx < types.length) interfaces.push(descriptorToType(types[tIdx]));
      }
    }

    const simpleName = className.includes(".") ? className.slice(className.lastIndexOf(".") + 1) : className;
    const isKotlinHint =
      className.startsWith("kotlin.") ||
      className.startsWith("kotlinx.") ||
      simpleName.endsWith("Kt") ||
      (sourceFile?.endsWith(".kt") ?? false);
    const isObfuscatedNameHint =
      /^[a-zA-Z]$/.test(simpleName) || /^[a-z]\.[a-z]\.[a-zA-Z]$/.test(className);

    classes.push({
      descriptor,
      name: className,
      packageName,
      superClass,
      interfaces,
      accessFlags: decodeAccessFlags(accessFlagsNum),
      sourceFile,
      isKotlinHint,
      isObfuscatedNameHint,
    });
  }

  return {
    metadata: {
      path,
      sizeBytes: buf.length,
      version,
      checksumHex: checksum,
      signatureSha1Hex,
      endianTag,
      stringCount: stringIdsSize,
      typeCount: typeIdsSize,
      protoCount: protoIdsSize,
      fieldCount: fieldIdsSize,
      methodCount: methodIdsSize,
      classDefCount: classDefsSize,
      truncated,
    },
    strings,
    classes,
    methods,
    fields,
    totalClasses: classDefsSize,
    totalMethods: methodIdsSize,
    totalFields: fieldIdsSize,
  };
}
