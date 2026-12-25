// Pure zero-dependency PDF 1.4 document writer for offline forensic reports.
// Produces valid multi-page PDFs with Helvetica / Helvetica-Bold fonts, clean margins,
// automatic word wrapping, and reproducible structure.

function pdfEscape(text: string): string {
  // Convert to safe ASCII-printable subset for built-in PDF Helvetica Type1 encoding
  const ascii = text
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[\u2013\u2014\u2192]/g, "-")
    .replace(/[^\x20-\x7e]/g, " ");
  return ascii.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLine(text: string, maxChars: number): string[] {
  const words = text.split(/\s+/);
  const out: string[] = [];
  let line = "";
  for (const w of words) {
    if ((line ? `${line} ${w}` : w).length <= maxChars) {
      line = line ? `${line} ${w}` : w;
    } else {
      if (line) out.push(line);
      line = w.length > maxChars ? w.slice(0, maxChars) : w;
    }
  }
  if (line) out.push(line);
  return out.length > 0 ? out : [""];
}

export interface PdfLine {
  text: string;
  size?: number;
  bold?: boolean;
  indent?: number;
  gapAfter?: number;
  color?: [number, number, number]; // 0..1 RGB
}

export function buildPdfBuffer(title: string, lines: PdfLine[]): Buffer {
  const pageWidth = 595.28; // A4 pt
  const pageHeight = 841.89;
  const marginX = 44;
  const marginTop = 52;
  const marginBottom = 48;

  const pages: string[][] = [[]];
  let y = pageHeight - marginTop;

  const newPage = () => {
    pages.push([]);
    y = pageHeight - marginTop;
  };

  for (const item of lines) {
    const size = item.size ?? 9.5;
    const lineHeight = size * 1.42;
    const indent = item.indent ?? 0;
    const maxChars = Math.max(24, Math.floor((pageWidth - marginX * 2 - indent) / (size * 0.52)));
    const wrapped = wrapLine(item.text, maxChars);

    for (const part of wrapped) {
      if (y - lineHeight < marginBottom) newPage();
      const [r, g, b] = item.color ?? [0.1, 0.13, 0.16];
      const font = item.bold ? "/F2" : "/F1";
      const cmd = `BT ${r.toFixed(2)} ${g.toFixed(2)} ${b.toFixed(2)} rg ${font} ${size} Tf ${(marginX + indent).toFixed(1)} ${y.toFixed(1)} Td (${pdfEscape(part)}) Tj ET`;
      pages[pages.length - 1].push(cmd);
      y -= lineHeight;
    }
    y -= item.gapAfter ?? 2;
  }

  // Add subtle footer with page numbers
  pages.forEach((p, idx) => {
    const footer = `BT 0.45 0.48 0.52 rg /F1 8 Tf ${marginX} 26 Td (${pdfEscape(`${title}  |  Page ${idx + 1} of ${pages.length}`)}) Tj ET`;
    p.push(footer);
  });

  // Assemble PDF objects
  const objects: string[] = [];
  const addObj = (body: string) => {
    objects.push(body);
    return objects.length; // 1-indexed
  };

  const catalogId = addObj(""); // placeholder 1
  const pagesId = addObj(""); // placeholder 2
  const fontRegId = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const fontBoldId = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");

  const pageIds: number[] = [];
  for (const cmds of pages) {
    const streamData = cmds.join("\n");
    const contentId = addObj(`<< /Length ${Buffer.byteLength(streamData, "ascii")} >>\nstream\n${streamData}\nendstream`);
    const pageId = addObj(
      `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 ${fontRegId} 0 R /F2 ${fontBoldId} 0 R >> >> /Contents ${contentId} 0 R >>`
    );
    pageIds.push(pageId);
  }

  objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
  objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(Buffer.byteLength(pdf, "ascii"));
    pdf += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf, "ascii");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.from(pdf, "ascii");
}
