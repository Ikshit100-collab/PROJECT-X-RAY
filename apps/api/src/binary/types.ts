export type BinaryFormat = "elf" | "pe" | "macho" | "macho-fat" | "unknown";

export interface BinarySection {
  name: string;
  type: string;
  virtualAddress: string;
  fileOffset: number;
  size: number;
  flags: string[];
  entropy: number | null;
}

export interface BinarySegment {
  name: string;
  type: string;
  virtualAddress: string;
  fileOffset: number;
  fileSize: number;
  virtualSize: number;
  flags: string[];
}

export interface BinarySymbol {
  name: string;
  address: string;
  size: number;
  type: string;
  binding: string;
  source: "symtab" | "dynsym" | "export" | "macho-symtab";
}

export interface BinaryImportEntry {
  library: string;
  symbols: string[];
  functionCount: number;
  delayLoad: boolean;
}

export interface BinaryRelocation {
  offset: string;
  type: string;
  symbolName: string | null;
  section: string | null;
}

export interface BinaryStringEntry {
  offset: number;
  length: number;
  value: string;
}

export interface BinaryAnalysisResult {
  schemaVersion: "project-xray.binary.v1";
  id: string;
  projectId: string | null;
  analyzedAt: string;
  durationMs: number;
  file: {
    name: string;
    sizeBytes: number;
    sha256: string;
    sha1: string;
  };
  format: BinaryFormat;
  architecture: string;
  bits: 32 | 64 | null;
  endianness: "little" | "big" | null;
  entryPoint: string | null;
  fileType: string;
  headerFields: Array<{ label: string; value: string }>;
  sections: BinarySection[];
  segments: BinarySegment[];
  symbols: BinarySymbol[];
  symbolsTotal: number;
  imports: BinaryImportEntry[];
  exports: string[];
  dependencies: string[];
  relocations: BinaryRelocation[];
  relocationsTotal: number;
  strings: BinaryStringEntry[];
  stringsScannedBytes: number;
  entropy: {
    overall: number;
    blockSize: number;
    blocks: Array<{ offset: number; length: number; entropy: number }>;
  };
  limitations: string[];
}

export interface HexWindowResponse {
  binaryId: string;
  fileSize: number;
  offset: number;
  length: number;
  bytesPerRow: number;
  rows: Array<{
    offset: number;
    hex: string[];
    ascii: string;
  }>;
}

export interface BinaryCompareResult {
  leftId: string;
  rightId: string;
  leftName: string;
  rightName: string;
  sha256Match: boolean;
  formatMatch: boolean;
  archMatch: boolean;
  sizeDiffBytes: number;
  entropyDelta: number;
  sectionsAdded: string[];
  sectionsRemoved: string[];
  depsAdded: string[];
  depsRemoved: string[];
  symbolsAdded: string[];
  symbolsRemoved: string[];
  exportsAdded: string[];
  exportsRemoved: string[];
}
