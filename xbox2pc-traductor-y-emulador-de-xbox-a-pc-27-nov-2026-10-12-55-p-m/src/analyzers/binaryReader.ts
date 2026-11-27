import { ValidationIssue } from '../types/puentex';

export class SafeBinaryReader {
  private readonly view: DataView;
  public readonly bytes: Uint8Array;
  public readonly totalSize: number;

  constructor(buffer: ArrayBuffer, totalFileSize?: number) {
    this.bytes = new Uint8Array(buffer);
    this.view = new DataView(buffer);
    this.totalSize = totalFileSize ?? buffer.byteLength;
  }

  get byteLength(): number {
    return this.bytes.byteLength;
  }

  hasRange(offset: number, length: number): boolean {
    return offset >= 0 && length >= 0 && offset + length <= this.bytes.byteLength;
  }

  readUint8(offset: number): number | null {
    if (!this.hasRange(offset, 1)) return null;
    return this.view.getUint8(offset);
  }

  readUint16LE(offset: number): number | null {
    if (!this.hasRange(offset, 2)) return null;
    return this.view.getUint16(offset, true);
  }

  readUint16BE(offset: number): number | null {
    if (!this.hasRange(offset, 2)) return null;
    return this.view.getUint16(offset, false);
  }

  readUint32LE(offset: number): number | null {
    if (!this.hasRange(offset, 4)) return null;
    return this.view.getUint32(offset, true);
  }

  readUint32BE(offset: number): number | null {
    if (!this.hasRange(offset, 4)) return null;
    return this.view.getUint32(offset, false);
  }

  readAscii(offset: number, length: number): string {
    if (!this.hasRange(offset, length)) return '';
    let out = '';
    for (let i = 0; i < length; i++) {
      const ch = this.bytes[offset + i];
      if (ch === 0) break;
      out += ch >= 32 && ch <= 126 ? String.fromCharCode(ch) : '.';
    }
    return out;
  }

  readNullTerminatedAscii(offset: number, maxLen = 256): string | null {
    if (offset < 0 || offset >= this.bytes.byteLength) return null;
    let out = '';
    const limit = Math.min(this.bytes.byteLength, offset + maxLen);
    for (let i = offset; i < limit; i++) {
      const ch = this.bytes[i];
      if (ch === 0) return out;
      if (ch < 32 || ch > 126) return out;
      out += String.fromCharCode(ch);
    }
    return out;
  }

  readUtf16LE(offset: number, maxChars: number): string {
    if (offset < 0 || offset + 2 > this.bytes.byteLength) return '';
    let out = '';
    for (let i = 0; i < maxChars; i++) {
      const code = this.readUint16LE(offset + i * 2);
      if (code === null || code === 0) break;
      if (code >= 32 && code <= 0xffff) {
        out += String.fromCharCode(code);
      }
    }
    return out.trim();
  }

  formatMagicHex(count = 4): string {
    const len = Math.min(count, this.bytes.byteLength);
    if (len === 0) return 'Vacío';
    return Array.from(this.bytes.slice(0, len))
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ');
  }

  toHexPreview(maxBytes = 192): string[] {
    const lines: string[] = [];
    const limit = Math.min(this.bytes.byteLength, maxBytes);
    for (let offset = 0; offset < limit; offset += 16) {
      const slice = this.bytes.slice(offset, offset + 16);
      const hex = Array.from(slice)
        .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
        .join(' ')
        .padEnd(47, ' ');
      const ascii = Array.from(slice)
        .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
        .join('');
      lines.push(`${offset.toString(16).padStart(4, '0').toUpperCase()}  ${hex}  ${ascii}`);
    }
    return lines;
  }

  extractPrintableStrings(minLen = 5, maxStrings = 48): string[] {
    const results: string[] = [];
    const seen = new Set<string>();
    let current = '';

    for (let i = 0; i < this.bytes.byteLength; i++) {
      const b = this.bytes[i];
      if (b >= 32 && b <= 126) {
        current += String.fromCharCode(b);
      } else {
        if (current.length >= minLen) {
          const clean = current.trim();
          if (clean.length >= minLen && !seen.has(clean)) {
            seen.add(clean);
            results.push(clean);
            if (results.length >= maxStrings) return results;
          }
        }
        current = '';
      }
    }
    if (current.length >= minLen && results.length < maxStrings) {
      const clean = current.trim();
      if (!seen.has(clean)) results.push(clean);
    }
    return results;
  }
}

export function formatHex32(val: number): string {
  return `0x${(val >>> 0).toString(16).padStart(8, '0').toUpperCase()}`;
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function checkBoundsIssue(
  reader: SafeBinaryReader,
  offset: number,
  length: number,
  label: string,
  issues: ValidationIssue[]
): boolean {
  if (!reader.hasRange(offset, length)) {
    issues.push({
      severity: 'error',
      code: 'OUT_OF_BOUNDS',
      message: `Estructura truncada o offset fuera de límites al leer ${label} (offset ${formatHex32(offset)}, longitud ${length} B, tamaño leído ${reader.byteLength} B).`
    });
    return false;
  }
  return true;
}
