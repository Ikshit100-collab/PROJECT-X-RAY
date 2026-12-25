// Bounds-checked Android Binary XML (AXML) decoder -> structured DOM + readable XML string.

export interface AxmlAttribute {
  namespace: string | null;
  name: string;
  resourceId: number | null;
  valueType: number;
  rawValue: string | number | boolean | null;
  stringValue: string;
}

export interface AxmlElement {
  tag: string;
  namespace: string | null;
  attributes: AxmlAttribute[];
  children: AxmlElement[];
  text: string | null;
}

export interface AxmlParseResult {
  format: "binary-axml" | "plain-xml";
  root: AxmlElement | null;
  xml: string;
  warnings: string[];
}

const RES_XML_TYPE = 0x0003;
const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const RES_XML_START_NAMESPACE_TYPE = 0x0100;
const RES_XML_END_NAMESPACE_TYPE = 0x0101;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const RES_XML_CDATA_TYPE = 0x0104;

// Typed value constants
const TYPE_NULL = 0x00;
const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;
const TYPE_FLOAT = 0x04;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

export function parseStringPool(buf: Buffer, offset: number): { strings: string[]; nextOffset: number } {
  if (offset + 28 > buf.length) {
    throw new Error("Truncated RES_STRING_POOL header.");
  }
  const type = buf.readUInt16LE(offset);
  if (type !== RES_STRING_POOL_TYPE) {
    throw new Error(`Expected RES_STRING_POOL_TYPE (0x0001), got 0x${type.toString(16)}.`);
  }
  const headerSize = buf.readUInt16LE(offset + 2);
  const chunkSize = buf.readUInt32LE(offset + 4);
  const stringCount = buf.readUInt32LE(offset + 8);
  const flags = buf.readUInt32LE(offset + 16);
  const stringsStart = buf.readUInt32LE(offset + 20);
  const isUtf8 = (flags & (1 << 8)) !== 0;

  if (chunkSize < headerSize || offset + chunkSize > buf.length) {
    throw new Error("String pool chunk size exceeds buffer bounds.");
  }
  if (stringCount > 200_000) {
    throw new Error(`String pool count ${stringCount} exceeds safety cap.`);
  }

  const strings: string[] = [];
  const offsetsBase = offset + headerSize;
  const dataBase = offset + stringsStart;

  for (let i = 0; i < stringCount; i++) {
    const offPos = offsetsBase + i * 4;
    if (offPos + 4 > offset + chunkSize) {
      throw new Error("String pool offset table truncated.");
    }
    const strRel = buf.readUInt32LE(offPos);
    const pos = dataBase + strRel;
    if (pos >= offset + chunkSize) {
      strings.push("");
      continue;
    }

    if (isUtf8) {
      let p = pos;
      // Skip UTF-16 length (1 or 2 bytes)
      const u16Len1 = buf[p++] ?? 0;
      if (u16Len1 & 0x80) p++;
      if (p >= offset + chunkSize) {
        strings.push("");
        continue;
      }
      let byteLen = buf[p++] ?? 0;
      if (byteLen & 0x80) {
        byteLen = ((byteLen & 0x7f) << 8) | (buf[p++] ?? 0);
      }
      const end = Math.min(offset + chunkSize, p + byteLen);
      strings.push(buf.subarray(p, end).toString("utf8"));
    } else {
      if (pos + 2 > offset + chunkSize) {
        strings.push("");
        continue;
      }
      let charLen = buf.readUInt16LE(pos);
      let p = pos + 2;
      if (charLen & 0x8000) {
        if (p + 2 > offset + chunkSize) {
          strings.push("");
          continue;
        }
        charLen = ((charLen & 0x7fff) << 16) | buf.readUInt16LE(p);
        p += 2;
      }
      const end = Math.min(offset + chunkSize, p + charLen * 2);
      strings.push(buf.subarray(p, end).toString("utf16le"));
    }
  }

  return { strings, nextOffset: offset + chunkSize };
}

export function decodeAxml(buf: Buffer): AxmlParseResult {
  const warnings: string[] = [];

  if (buf.length < 8) {
    throw new Error("XML buffer too small (< 8 bytes).");
  }

  // Detect plain UTF-8 text XML (e.g. network_security_config.xml in some builds)
  const trimmedHead = buf.subarray(0, Math.min(64, buf.length)).toString("utf8").trimStart();
  if (trimmedHead.startsWith("<?xml") || trimmedHead.startsWith("<")) {
    return {
      format: "plain-xml",
      root: null,
      xml: buf.toString("utf8"),
      warnings,
    };
  }

  const rootType = buf.readUInt16LE(0);
  if (rootType !== RES_XML_TYPE) {
    throw new Error(`Invalid binary XML header type: 0x${rootType.toString(16)} (expected 0x0003).`);
  }
  const rootHeaderSize = buf.readUInt16LE(2);
  const totalSize = buf.readUInt32LE(4);
  if (totalSize > buf.length) {
    warnings.push(`Declared AXML size (${totalSize}) exceeds buffer length (${buf.length}); parsing available chunks.`);
  }
  const limit = Math.min(buf.length, totalSize);

  let pos = rootHeaderSize;
  let strings: string[] = [];
  let resIds: number[] = [];
  const nsMap = new Map<string, string>(); // uri -> prefix
  const stack: AxmlElement[] = [];
  let root: AxmlElement | null = null;
  let iterations = 0;

  while (pos + 8 <= limit && iterations < 100_000) {
    iterations++;
    const chunkType = buf.readUInt16LE(pos);
    const headerSize = buf.readUInt16LE(pos + 2);
    const chunkSize = buf.readUInt32LE(pos + 4);

    if (chunkSize < 8 || pos + chunkSize > limit) {
      warnings.push(`Truncated AXML chunk at offset ${pos} (type 0x${chunkType.toString(16)}).`);
      break;
    }

    if (chunkType === RES_STRING_POOL_TYPE) {
      const pool = parseStringPool(buf, pos);
      strings = pool.strings;
    } else if (chunkType === RES_XML_RESOURCE_MAP_TYPE) {
      resIds = [];
      for (let p = pos + headerSize; p + 4 <= pos + chunkSize; p += 4) {
        resIds.push(buf.readUInt32LE(p));
      }
    } else if (chunkType === RES_XML_START_NAMESPACE_TYPE) {
      if (pos + 24 <= pos + chunkSize) {
        const prefixIdx = buf.readInt32LE(pos + 16);
        const uriIdx = buf.readInt32LE(pos + 20);
        const prefix = strings[prefixIdx];
        const uri = strings[uriIdx];
        if (prefix && uri) nsMap.set(uri, prefix);
      }
    } else if (chunkType === RES_XML_END_NAMESPACE_TYPE) {
      // Nothing required for tree building
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE) {
      if (pos + 36 > pos + chunkSize) {
        warnings.push(`Malformed START_ELEMENT at offset ${pos}.`);
        break;
      }
      const nsIdx = buf.readInt32LE(pos + 16);
      const nameIdx = buf.readInt32LE(pos + 20);
      const attrStart = buf.readUInt16LE(pos + 24);
      const attrSize = buf.readUInt16LE(pos + 26);
      const attrCount = buf.readUInt16LE(pos + 28);

      const tag = strings[nameIdx] ?? `unknown_${nameIdx}`;
      const ns = nsIdx >= 0 ? (nsMap.get(strings[nsIdx] ?? "") ?? strings[nsIdx] ?? null) : null;
      const attrs: AxmlAttribute[] = [];

      const safeAttrSize = attrSize >= 20 ? attrSize : 20;
      const attrBase = pos + 16 + attrStart;

      for (let i = 0; i < attrCount; i++) {
        const aOff = attrBase + i * safeAttrSize;
        if (aOff + 20 > pos + chunkSize) break;
        const aNsIdx = buf.readInt32LE(aOff);
        const aNameIdx = buf.readInt32LE(aOff + 4);
        const aRawStrIdx = buf.readInt32LE(aOff + 8);
        const aValueType = buf[aOff + 15] ?? TYPE_NULL;
        const aData = buf.readUInt32LE(aOff + 16);
        const aSigned = buf.readInt32LE(aOff + 16);

        const attrName = strings[aNameIdx] ?? `attr_${aNameIdx}`;
        const attrNs = aNsIdx >= 0 ? (nsMap.get(strings[aNsIdx] ?? "") ?? strings[aNsIdx] ?? null) : null;
        const resourceId = aNameIdx >= 0 && aNameIdx < resIds.length ? resIds[aNameIdx] : null;

        let rawValue: string | number | boolean | null = null;
        let stringValue = "";

        if (aRawStrIdx >= 0 && aRawStrIdx < strings.length) {
          rawValue = strings[aRawStrIdx];
          stringValue = strings[aRawStrIdx];
        } else if (aValueType === TYPE_STRING) {
          const s = strings[aData] ?? "";
          rawValue = s;
          stringValue = s;
        } else if (aValueType === TYPE_INT_BOOLEAN) {
          const b = aData !== 0;
          rawValue = b;
          stringValue = b ? "true" : "false";
        } else if (aValueType === TYPE_INT_DEC) {
          rawValue = aSigned;
          stringValue = String(aSigned);
        } else if (aValueType === TYPE_INT_HEX) {
          rawValue = aData;
          stringValue = `0x${aData.toString(16)}`;
        } else if (aValueType === TYPE_REFERENCE) {
          rawValue = aData;
          stringValue = `@0x${aData.toString(16).padStart(8, "0")}`;
        } else if (aValueType === TYPE_FLOAT) {
          const f = buf.readFloatLE(aOff + 16);
          rawValue = f;
          stringValue = String(f);
        } else {
          rawValue = aData;
          stringValue = aData === 0 ? "" : String(aData);
        }

        attrs.push({
          namespace: attrNs,
          name: attrName,
          resourceId,
          valueType: aValueType,
          rawValue,
          stringValue,
        });
      }

      const el: AxmlElement = { tag, namespace: ns, attributes: attrs, children: [], text: null };
      if (stack.length > 0) {
        stack[stack.length - 1].children.push(el);
      } else {
        root = el;
      }
      stack.push(el);
    } else if (chunkType === RES_XML_END_ELEMENT_TYPE) {
      stack.pop();
    } else if (chunkType === RES_XML_CDATA_TYPE) {
      if (stack.length > 0 && pos + 20 <= pos + chunkSize) {
        const strIdx = buf.readInt32LE(pos + 16);
        if (strings[strIdx]) {
          stack[stack.length - 1].text = strings[strIdx];
        }
      }
    }

    pos += chunkSize;
  }

  const xml = root ? `<?xml version="1.0" encoding="utf-8"?>\n${serializeElement(root, 0, nsMap)}` : "";
  return { format: "binary-axml", root, xml, warnings };
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function serializeElement(el: AxmlElement, depth: number, nsMap: Map<string, string>): string {
  const pad = "  ".repeat(depth);
  const tagName = el.namespace ? `${el.namespace}:${el.tag}` : el.tag;
  const nsAttrs =
    depth === 0
      ? [...nsMap.entries()].map(([uri, prefix]) => ` xmlns:${prefix}="${escapeXml(uri)}"`).join("")
      : "";
  const attrs = el.attributes
    .map((a) => {
      const k = a.namespace ? `${a.namespace}:${a.name}` : a.name;
      return ` ${k}="${escapeXml(a.stringValue)}"`;
    })
    .join("");

  if (el.children.length === 0 && !el.text) {
    return `${pad}<${tagName}${nsAttrs}${attrs} />`;
  }
  if (el.children.length === 0 && el.text) {
    return `${pad}<${tagName}${nsAttrs}${attrs}>${escapeXml(el.text)}</${tagName}>`;
  }
  const kids = el.children.map((c) => serializeElement(c, depth + 1, nsMap)).join("\n");
  return `${pad}<${tagName}${nsAttrs}${attrs}>\n${kids}\n${pad}</${tagName}>`;
}

export function getAttr(el: AxmlElement, name: string): AxmlAttribute | undefined {
  return el.attributes.find((a) => a.name === name);
}
