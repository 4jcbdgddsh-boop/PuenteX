import {
  ImportEntry,
  InferenceNote,
  ProvenFact,
  SectionInfo,
  ValidationIssue
} from '../types/puentex';
import { checkBoundsIssue, formatHex32, SafeBinaryReader } from './binaryReader';

export interface XexAnalysisOutput {
  format: 'XEX2' | 'XEX1' | 'MALFORMED';
  isMalformed: boolean;
  isEncryptedOrSigned: boolean;
  architecture: string;
  endianness: 'Big-Endian';
  provenFacts: ProvenFact[];
  inferences: InferenceNote[];
  sections: SectionInfo[];
  imports: ImportEntry[];
  validationIssues: ValidationIssue[];
}

const XEX_OPT_TAGS: Record<number, string> = {
  0x000002ff: 'Import Libraries',
  0x000003ff: 'Static Libraries',
  0x00010001: 'Resource Info',
  0x00010100: 'Entry Point',
  0x00010201: 'Image Base Address',
  0x000103ff: 'Static Libraries (v2)',
  0x000200ff: 'Base File Format / Compresión',
  0x00030000: 'Base Address',
  0x00040006: 'Execution Info (Title ID)',
  0x00040310: 'Game Ratings',
  0x00008005: 'System Flags'
};

export function analyzeXex(reader: SafeBinaryReader): XexAnalysisOutput {
  const provenFacts: ProvenFact[] = [];
  const inferences: InferenceNote[] = [];
  const sections: SectionInfo[] = [];
  const imports: ImportEntry[] = [];
  const validationIssues: ValidationIssue[] = [];
  let isMalformed = false;

  const magic = reader.readAscii(0, 4);
  if (magic !== 'XEX2' && magic !== 'XEX1') {
    isMalformed = true;
    validationIssues.push({
      severity: 'error',
      code: 'XEX_INVALID_MAGIC',
      message: `Firma esperada 'XEX2' o 'XEX1', encontrada '${magic || 'vacía'}'.`
    });
    return {
      format: 'MALFORMED',
      isMalformed,
      isEncryptedOrSigned: false,
      architecture: 'Desconocida',
      endianness: 'Big-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      validationIssues
    };
  }

  const format = magic as 'XEX2' | 'XEX1';
  provenFacts.push({ label: 'Firma de cabecera', value: `${format} (Xbox 360 Executable)`, offsetHex: '0x00000000' });

  // XEX2 fixed header is 24 bytes (Big-Endian)
  if (!checkBoundsIssue(reader, 0, 24, 'Cabecera fija XEX', validationIssues)) {
    return {
      format: 'MALFORMED',
      isMalformed: true,
      isEncryptedOrSigned: true,
      architecture: 'PowerPC Xenon 64-bit',
      endianness: 'Big-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      validationIssues
    };
  }

  const moduleFlags = reader.readUint32BE(4) ?? 0;
  const peDataOffset = reader.readUint32BE(8) ?? 0;
  const securityInfoOffset = reader.readUint32BE(16) ?? 0;
  const optHeaderCount = reader.readUint32BE(20) ?? 0;

  provenFacts.push({ label: 'Module Flags', value: formatHex32(moduleFlags), offsetHex: '0x00000004' });
  provenFacts.push({ label: 'Offset de datos PE internos', value: formatHex32(peDataOffset), offsetHex: '0x00000008' });
  provenFacts.push({ label: 'Offset de Security Info', value: formatHex32(securityInfoOffset), offsetHex: '0x00000010' });
  provenFacts.push({ label: 'Cabeceras opcionales declaradas', value: `${optHeaderCount}`, offsetHex: '0x00000014' });

  if (peDataOffset > reader.totalSize && reader.totalSize > 0) {
    isMalformed = true;
    validationIssues.push({
      severity: 'error',
      code: 'XEX_PE_OFFSET_OOB',
      message: `PEDataOffset (${formatHex32(peDataOffset)}) supera el tamaño total del archivo (${reader.totalSize} B).`
    });
  }

  if (optHeaderCount > 128) {
    isMalformed = true;
    validationIssues.push({
      severity: 'error',
      code: 'XEX_OPT_COUNT_ANOMALY',
      message: `Cantidad anómala de cabeceras opcionales (${optHeaderCount}).`
    });
  }

  let isEncrypted = false;
  let compressionMode = 'Sin especificar';

  const safeOptCount = Math.min(optHeaderCount, 64);
  for (let i = 0; i < safeOptCount; i++) {
    const entryOffset = 24 + i * 8;
    if (!reader.hasRange(entryOffset, 8)) {
      isMalformed = true;
      validationIssues.push({
        severity: 'error',
        code: 'XEX_OPT_TABLE_TRUNCATED',
        message: `La tabla de cabeceras opcionales XEX se trunca en la entrada ${i}.`
      });
      break;
    }

    const key = reader.readUint32BE(entryOffset) ?? 0;
    const valueOrOffset = reader.readUint32BE(entryOffset + 4) ?? 0;
    const tagName = XEX_OPT_TAGS[key] ?? `Tag ${formatHex32(key)}`;
    const lowByte = key & 0xff;

    // In XEX2, lowByte === 0x00 or 0x01 stores value inline in the 4 bytes; 0xFF or >1 is a file offset
    if (key === 0x00010100) {
      provenFacts.push({ label: 'Entry Point (PowerPC)', value: formatHex32(valueOrOffset), offsetHex: formatHex32(entryOffset + 4) });
    } else if (key === 0x00010201 || key === 0x00030000) {
      provenFacts.push({ label: tagName, value: formatHex32(valueOrOffset), offsetHex: formatHex32(entryOffset + 4) });
    } else if (key === 0x00040006 && lowByte !== 0) {
      // Execution Info at offset
      if (reader.hasRange(valueOrOffset, 24)) {
        const mediaId = reader.readUint32BE(valueOrOffset) ?? 0;
        const version = reader.readUint32BE(valueOrOffset + 4) ?? 0;
        const baseVersion = reader.readUint32BE(valueOrOffset + 8) ?? 0;
        const titleId = reader.readUint32BE(valueOrOffset + 12) ?? 0;
        provenFacts.push({ label: 'Title ID (Execution Info)', value: formatHex32(titleId), offsetHex: formatHex32(valueOrOffset + 12) });
        provenFacts.push({ label: 'Media ID / Versión', value: `${formatHex32(mediaId)} / v${formatHex32(version)} (base ${formatHex32(baseVersion)})` });
      }
    } else if (key === 0x000200ff) {
      if (reader.hasRange(valueOrOffset, 8)) {
        const encType = reader.readUint16BE(valueOrOffset + 4) ?? 0;
        const compType = reader.readUint16BE(valueOrOffset + 6) ?? 0;
        isEncrypted = encType !== 0;
        compressionMode = compType === 0 ? 'Sin compresión' : compType === 1 ? 'Básica' : compType === 2 ? 'Normal (LZX)' : `Modo ${compType}`;
        provenFacts.push({
          label: 'Cifrado / Compresión XEX',
          value: `${isEncrypted ? 'Cifrado (Retail/Devkit AES)' : 'Sin cifrar'} · ${compressionMode}`,
          offsetHex: formatHex32(valueOrOffset + 4)
        });
      }
    } else if (key === 0x000002ff) {
      // Import Libraries header: 4-byte total size, 4-byte string table size, 4-byte count, then null-terminated names
      if (reader.hasRange(valueOrOffset, 12)) {
        const strTableSize = reader.readUint32BE(valueOrOffset + 4) ?? 0;
        const libCount = reader.readUint32BE(valueOrOffset + 8) ?? 0;
        let cursor = valueOrOffset + 12;
        const strEnd = Math.min(reader.byteLength, cursor + Math.min(strTableSize, 4096));
        let parsedLibs = 0;
        while (cursor < strEnd && parsedLibs < libCount && parsedLibs < 32) {
          const libName = reader.readNullTerminatedAscii(cursor, 128);
          if (!libName) break;
          imports.push({
            library: libName,
            functions: ['Tabla de importación XEX2'],
            classification: libName.toLowerCase().includes('d3d') ? 'directx_console' : 'xbox_console_only'
          });
          cursor += libName.length + 1;
          // XEX string table entries are 4-byte aligned in some builds; skip zero padding
          while (cursor < strEnd && reader.readUint8(cursor) === 0) cursor++;
          parsedLibs++;
        }
      }
    } else {
      provenFacts.push({ label: tagName, value: formatHex32(valueOrOffset), offsetHex: formatHex32(entryOffset) });
    }
  }

  // Fallback string scan if XEX2 optional import table was not present or outside header slice
  if (imports.length === 0) {
    const strings = reader.extractPrintableStrings(5, 64);
    const knownLibs = ['xboxkrnl.exe', 'xam.xex', 'xbdm.xex', 'd3d9.dll', 'xaudio2', 'xinput'];
    for (const s of strings) {
      for (const kw of knownLibs) {
        if (s.toLowerCase().includes(kw) && !imports.some((i) => i.library === s)) {
          imports.push({
            library: s,
            functions: ['Detectado en cadenas de cabecera'],
            classification: kw.includes('d3d') ? 'directx_console' : 'xbox_console_only'
          });
        }
      }
    }
  }

  inferences.push({
    claim: 'Arquitectura CPU PowerPC Xenon de 3 núcleos (Big-Endian) incompatible directamente con x86_64 de PC.',
    basis: `Formato ${format} exclusivo de Xbox 360.`,
    confidence: 'alta'
  });

  inferences.push({
    claim: 'Los datos PE internos del ejecutable no pueden correr en Windows sin recompilación PowerPC -> x86_64 (ej. Xenia).',
    basis: 'Las instrucciones de CPU y el mapa de memoria de GPU Xenos (eDRAM) difieren del hardware de PC.',
    confidence: 'alta'
  });

  return {
    format,
    isMalformed,
    isEncryptedOrSigned: isEncrypted || securityInfoOffset > 0,
    architecture: 'PowerPC Xenon 64-bit',
    endianness: 'Big-Endian',
    provenFacts,
    inferences,
    sections,
    imports,
    validationIssues
  };
}
