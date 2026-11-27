import {
  ImportEntry,
  InferenceNote,
  ProvenFact,
  SectionInfo,
  ValidationIssue
} from '../types/puentex';
import { checkBoundsIssue, formatHex32, SafeBinaryReader } from './binaryReader';

export interface XbeAnalysisOutput {
  isMalformed: boolean;
  isEncryptedOrSigned: boolean;
  architecture: string;
  endianness: 'Little-Endian';
  provenFacts: ProvenFact[];
  inferences: InferenceNote[];
  sections: SectionInfo[];
  imports: ImportEntry[];
  validationIssues: ValidationIssue[];
}

export function analyzeXbe(reader: SafeBinaryReader): XbeAnalysisOutput {
  const provenFacts: ProvenFact[] = [];
  const inferences: InferenceNote[] = [];
  const sections: SectionInfo[] = [];
  const imports: ImportEntry[] = [];
  const validationIssues: ValidationIssue[] = [];
  let isMalformed = false;

  const magic = reader.readAscii(0, 4);
  if (magic !== 'XBEH') {
    isMalformed = true;
    validationIssues.push({
      severity: 'error',
      code: 'XBE_INVALID_MAGIC',
      message: `Firma esperada 'XBEH', encontrada '${magic || 'vacía'}'. El archivo está dañado o no es un ejecutable de Xbox Original.`
    });
    return {
      isMalformed,
      isEncryptedOrSigned: false,
      architecture: 'Desconocida',
      endianness: 'Little-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      validationIssues
    };
  }

  provenFacts.push({ label: 'Firma de cabecera', value: 'XBEH (Xbox Original Executable)', offsetHex: '0x00000000' });

  // Minimum XBE header size is 0x178 bytes
  if (!checkBoundsIssue(reader, 0, 0x178, 'Cabecera principal XBE', validationIssues)) {
    isMalformed = true;
    return {
      isMalformed,
      isEncryptedOrSigned: true,
      architecture: 'x86 32-bit (Pentium III Xbox)',
      endianness: 'Little-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      validationIssues
    };
  }

  const baseAddress = reader.readUint32LE(0x104) ?? 0;
  const sizeOfHeaders = reader.readUint32LE(0x108) ?? 0;
  const sizeOfImage = reader.readUint32LE(0x10c) ?? 0;
  const certAddress = reader.readUint32LE(0x118) ?? 0;
  const numSections = reader.readUint32LE(0x11c) ?? 0;
  const sectionHeadersAddr = reader.readUint32LE(0x120) ?? 0;
  const entryPointRaw = reader.readUint32LE(0x128) ?? 0;
  const kernelThunkRaw = reader.readUint32LE(0x158) ?? 0;
  const numLibs = reader.readUint32LE(0x160) ?? 0;
  const libVersionsAddr = reader.readUint32LE(0x164) ?? 0;

  provenFacts.push({ label: 'Dirección base virtual', value: formatHex32(baseAddress), offsetHex: '0x00000104' });
  provenFacts.push({ label: 'Tamaño de cabecera / imagen', value: `${sizeOfHeaders} B / ${sizeOfImage} B`, offsetHex: '0x00000108' });
  provenFacts.push({ label: 'Secciones declaradas', value: `${numSections}`, offsetHex: '0x0000011C' });
  provenFacts.push({ label: 'Entry Point (XOR codificado)', value: formatHex32(entryPointRaw), offsetHex: '0x00000128' });
  provenFacts.push({ label: 'Kernel Image Thunk (XOR)', value: formatHex32(kernelThunkRaw), offsetHex: '0x00000158' });

  // Decode XBE Entry Point and Kernel Thunk with real Xbox Retail vs Debug XOR keys
  const RETAIL_ENTRY_XOR = 0xa8fc57ab;
  const DEBUG_ENTRY_XOR = 0x94859d4b;
  const RETAIL_THUNK_XOR = 0x5b6d40b6;
  const DEBUG_THUNK_XOR = 0xefb1f152;

  const retailEntry = (entryPointRaw ^ RETAIL_ENTRY_XOR) >>> 0;
  const debugEntry = (entryPointRaw ^ DEBUG_ENTRY_XOR) >>> 0;
  const imageEnd = (baseAddress + sizeOfImage) >>> 0;

  if (retailEntry >= baseAddress && retailEntry < imageEnd) {
    provenFacts.push({
      label: 'Entry Point decodificado (Clave Retail)',
      value: formatHex32(retailEntry)
    });
    provenFacts.push({
      label: 'Kernel Thunk decodificado (Retail)',
      value: formatHex32((kernelThunkRaw ^ RETAIL_THUNK_XOR) >>> 0)
    });
  } else if (debugEntry >= baseAddress && debugEntry < imageEnd) {
    provenFacts.push({
      label: 'Entry Point decodificado (Clave Debug)',
      value: formatHex32(debugEntry)
    });
    provenFacts.push({
      label: 'Kernel Thunk decodificado (Debug)',
      value: formatHex32((kernelThunkRaw ^ DEBUG_THUNK_XOR) >>> 0)
    });
  }

  // Validate virtual-to-file mapping for Certificate
  const certOffset = certAddress >= baseAddress ? certAddress - baseAddress : -1;
  if (certOffset > 0 && reader.hasRange(certOffset, 0x64)) {
    const titleId = reader.readUint32LE(certOffset + 0x08) ?? 0;
    const titleName = reader.readUtf16LE(certOffset + 0x0c, 40);
    provenFacts.push({
      label: 'Title ID (Certificado XBE)',
      value: formatHex32(titleId),
      offsetHex: formatHex32(certOffset + 0x08)
    });
    if (titleName) {
      provenFacts.push({
        label: 'Nombre interno del título',
        value: titleName,
        offsetHex: formatHex32(certOffset + 0x0c)
      });
    }
  } else if (certAddress !== 0) {
    validationIssues.push({
      severity: 'advertencia',
      code: 'XBE_CERT_OUT_OF_SLICE',
      message: `El certificado XBE (${formatHex32(certAddress)}) queda fuera del rango leído o la cabecera es inválida.`
    });
  }

  // Parse section headers safely (each is 56 bytes = 0x38)
  const secOffset = sectionHeadersAddr >= baseAddress ? sectionHeadersAddr - baseAddress : -1;
  if (numSections > 0 && numSections <= 128 && secOffset > 0) {
    for (let i = 0; i < numSections; i++) {
      const entryOff = secOffset + i * 0x38;
      if (!reader.hasRange(entryOff, 0x38)) {
        validationIssues.push({
          severity: 'advertencia',
          code: 'XBE_SECTION_TRUNCATED',
          message: `La tabla de secciones se trunca en el índice ${i}.`
        });
        break;
      }
      const flags = reader.readUint32LE(entryOff) ?? 0;
      const vAddr = reader.readUint32LE(entryOff + 0x04) ?? 0;
      const rawAddr = reader.readUint32LE(entryOff + 0x0c) ?? 0;
      const rawSize = reader.readUint32LE(entryOff + 0x10) ?? 0;
      const nameAddr = reader.readUint32LE(entryOff + 0x14) ?? 0;
      const nameOff = nameAddr >= baseAddress ? nameAddr - baseAddress : -1;
      const secName = nameOff > 0 ? reader.readNullTerminatedAscii(nameOff, 32) || `.sec${i}` : `.sec${i}`;

      sections.push({
        name: secName,
        virtualAddress: formatHex32(vAddr),
        rawSize,
        rawOffset: formatHex32(rawAddr),
        flags: formatHex32(flags)
      });
    }
  } else if (numSections > 128) {
    isMalformed = true;
    validationIssues.push({
      severity: 'error',
      code: 'XBE_TOO_MANY_SECTIONS',
      message: `Número anómalo de secciones (${numSections}); posible cabecera corrupta.`
    });
  }

  // Parse Library Versions safely (each entry is 16 bytes)
  const libsOff = libVersionsAddr >= baseAddress ? libVersionsAddr - baseAddress : -1;
  const detectedLibs: string[] = [];
  if (numLibs > 0 && numLibs <= 64 && libsOff > 0) {
    for (let i = 0; i < numLibs; i++) {
      const entryOff = libsOff + i * 16;
      if (!reader.hasRange(entryOff, 16)) break;
      const libName = reader.readAscii(entryOff, 8).replace(/\./g, '').trim();
      const major = reader.readUint16LE(entryOff + 8) ?? 0;
      const minor = reader.readUint16LE(entryOff + 10) ?? 0;
      const build = reader.readUint16LE(entryOff + 12) ?? 0;
      if (libName) {
        detectedLibs.push(`${libName} (v${major}.${minor}.${build})`);
      }
    }
  }

  if (detectedLibs.length > 0) {
    provenFacts.push({ label: 'Bibliotecas XDK enlazadas', value: detectedLibs.join(', ') });
    for (const lib of detectedLibs) {
      const lower = lib.toLowerCase();
      imports.push({
        library: lib,
        functions: ['Enlace estático XDK'],
        classification: lower.includes('d3d') ? 'directx_console' : 'xbox_console_only'
      });
    }
  }

  // Always note Xbox kernel requirement proven by kernelThunkRaw != 0
  if (kernelThunkRaw !== 0) {
    imports.push({
      library: 'xboxkrnl.exe',
      functions: ['Tabla de thunks del kernel de Xbox Original'],
      classification: 'xbox_console_only'
    });
  }

  inferences.push({
    claim: 'Arquitectura CPU x86 de 32 bits (Intel Pentium III modificado) con GPU NVIDIA NV2A.',
    basis: 'Especificación hardware estándar del formato XBEH de Xbox Original.',
    confidence: 'alta'
  });

  if (sections.some((s) => s.name.toLowerCase().includes('d3d'))) {
    inferences.push({
      claim: 'Usa pipeline gráfico D3D8 de Xbox (pushbuffers NV2A) incompatible directamente con D3D8 de PC.',
      basis: 'Presencia de sección D3D dentro de la tabla de secciones XBE.',
      confidence: 'alta'
    });
  }

  return {
    isMalformed,
    isEncryptedOrSigned: true,
    architecture: 'x86 32-bit (Pentium III Xbox)',
    endianness: 'Little-Endian',
    provenFacts,
    inferences,
    sections,
    imports,
    validationIssues
  };
}
