import {
  ImportEntry,
  InferenceNote,
  ProvenFact,
  SectionInfo,
  ValidationIssue,
  XboxGeneration
} from '../types/puentex';
import { checkBoundsIssue, formatHex32, SafeBinaryReader } from './binaryReader';

export interface PeAnalysisOutput {
  format: 'PE32' | 'PE32+' | 'MALFORMED';
  generation: XboxGeneration;
  generationEvidence: string[];
  isMalformed: boolean;
  architecture: string;
  endianness: 'Little-Endian' | 'Big-Endian';
  provenFacts: ProvenFact[];
  inferences: InferenceNote[];
  sections: SectionInfo[];
  imports: ImportEntry[];
  exports: string[];
  validationIssues: ValidationIssue[];
}

const MACHINE_NAMES: Record<number, string> = {
  0x014c: 'x86 32-bit (Intel 386)',
  0x8664: 'x86_64 (AMD64 / 64-bit)',
  0xaa64: 'ARM64 (AArch64)',
  0x01c4: 'ARMv7 Thumb-2',
  0x01f2: 'PowerPC Xbox 360'
};

const SUBSYSTEM_NAMES: Record<number, string> = {
  1: 'Native (Kernel Driver)',
  2: 'Windows GUI (Escritorio)',
  3: 'Windows CUI (Consola)',
  14: 'Xbox (Consola)'
};

function classifyDllImport(dllName: string): ImportEntry['classification'] {
  const lower = dllName.toLowerCase();
  if (
    lower.includes('_xs.dll') ||
    lower.includes('_x.dll') ||
    lower.includes('d3d12_x') ||
    lower.includes('d3d11_x') ||
    lower.includes('xg_x')
  ) {
    return lower.includes('d3d') || lower.includes('xg_') ? 'directx_console' : 'xbox_console_only';
  }
  if (
    lower.includes('xgameplatform') ||
    lower.includes('dstorage_xs') ||
    lower.includes('xboxkrnl') ||
    lower === 'xam.xex' ||
    lower.includes('durango') ||
    lower.includes('scarlett')
  ) {
    return 'xbox_console_only';
  }
  if (lower.includes('xgameruntime') || lower.includes('microsoft.xbox.services')) {
    return 'gdk_shared';
  }
  if (
    lower.startsWith('kernel32') ||
    lower.startsWith('user32') ||
    lower.startsWith('gdi32') ||
    lower.startsWith('advapi32') ||
    lower.startsWith('ntdll') ||
    lower.startsWith('ws2_32') ||
    lower.startsWith('ucrtbase') ||
    lower.startsWith('vcruntime') ||
    lower.startsWith('msvcp') ||
    lower.startsWith('api-ms-win-') ||
    lower.startsWith('d3d11') ||
    lower.startsWith('d3d12') ||
    lower.startsWith('dxgi') ||
    lower.startsWith('xinput') ||
    lower.startsWith('xaudio2')
  ) {
    return 'win32_standard';
  }
  return 'unknown';
}

interface RawSection {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawOffset: number;
  characteristics: number;
}

function rvaToOffset(rva: number, sections: RawSection[]): number | null {
  if (rva === 0) return null;
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      return s.rawOffset + (rva - s.virtualAddress);
    }
  }
  return rva;
}

export function analyzePe(reader: SafeBinaryReader): PeAnalysisOutput {
  const provenFacts: ProvenFact[] = [];
  const inferences: InferenceNote[] = [];
  const sections: SectionInfo[] = [];
  const rawSections: RawSection[] = [];
  const imports: ImportEntry[] = [];
  const exports: string[] = [];
  const validationIssues: ValidationIssue[] = [];
  const generationEvidence: string[] = [];

  if (!checkBoundsIssue(reader, 0, 0x40, 'Cabecera DOS MZ', validationIssues)) {
    return {
      format: 'MALFORMED',
      generation: 'Desconocido',
      generationEvidence,
      isMalformed: true,
      architecture: 'Desconocida',
      endianness: 'Little-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      exports,
      validationIssues
    };
  }

  const mz = reader.readAscii(0, 2);
  if (mz !== 'MZ') {
    validationIssues.push({
      severity: 'error',
      code: 'PE_INVALID_MZ',
      message: `Firma DOS esperada 'MZ', encontrada '${mz}'.`
    });
    return {
      format: 'MALFORMED',
      generation: 'Desconocido',
      generationEvidence,
      isMalformed: true,
      architecture: 'Desconocida',
      endianness: 'Little-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      exports,
      validationIssues
    };
  }

  const peOffset = reader.readUint32LE(0x3c) ?? 0;
  provenFacts.push({ label: 'Offset cabecera PE (e_lfanew)', value: formatHex32(peOffset), offsetHex: '0x0000003C' });

  if (!checkBoundsIssue(reader, peOffset, 24, 'Cabecera COFF PE', validationIssues)) {
    return {
      format: 'MALFORMED',
      generation: 'Desconocido',
      generationEvidence,
      isMalformed: true,
      architecture: 'Desconocida',
      endianness: 'Little-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      exports,
      validationIssues
    };
  }

  const b0 = reader.readUint8(peOffset);
  const b1 = reader.readUint8(peOffset + 1);
  const b2 = reader.readUint8(peOffset + 2);
  const b3 = reader.readUint8(peOffset + 3);
  if (!(b0 === 0x50 && b1 === 0x45 && b2 === 0x00 && b3 === 0x00)) {
    validationIssues.push({
      severity: 'error',
      code: 'PE_INVALID_SIGNATURE',
      message: `Firma 'PE\\0\\0' no válida en el offset ${formatHex32(peOffset)}.`
    });
    return {
      format: 'MALFORMED',
      generation: 'Desconocido',
      generationEvidence,
      isMalformed: true,
      architecture: 'Desconocida',
      endianness: 'Little-Endian',
      provenFacts,
      inferences,
      sections,
      imports,
      exports,
      validationIssues
    };
  }

  const coffOffset = peOffset + 4;
  const machine = reader.readUint16LE(coffOffset) ?? 0;
  const numSections = reader.readUint16LE(coffOffset + 2) ?? 0;
  const optHeaderSize = reader.readUint16LE(coffOffset + 16) ?? 0;
  const characteristics = reader.readUint16LE(coffOffset + 18) ?? 0;
  const isDll = (characteristics & 0x2000) !== 0;

  const architecture = MACHINE_NAMES[machine] ?? `Machine ${formatHex32(machine)}`;
  const endianness: 'Little-Endian' | 'Big-Endian' = machine === 0x01f2 ? 'Big-Endian' : 'Little-Endian';

  provenFacts.push({ label: 'Arquitectura COFF', value: architecture, offsetHex: formatHex32(coffOffset) });
  provenFacts.push({ label: 'Tipo de módulo', value: isDll ? 'Biblioteca dinámica (DLL)' : 'Ejecutable (EXE)' });
  provenFacts.push({ label: 'Secciones declaradas', value: `${numSections}`, offsetHex: formatHex32(coffOffset + 2) });

  const optOffset = coffOffset + 20;
  let format: 'PE32' | 'PE32+' = 'PE32';
  let subsystem = 0;
  let importRva = 0;
  let exportRva = 0;

  if (optHeaderSize >= 24 && reader.hasRange(optOffset, Math.min(optHeaderSize, 128))) {
    const optMagic = reader.readUint16LE(optOffset) ?? 0;
    format = optMagic === 0x020b ? 'PE32+' : 'PE32';
    const entryRva = reader.readUint32LE(optOffset + 16) ?? 0;
    subsystem = reader.readUint16LE(optOffset + 68) ?? 0;

    provenFacts.push({ label: 'Formato PE opcional', value: format, offsetHex: formatHex32(optOffset) });
    provenFacts.push({ label: 'Entry Point RVA', value: formatHex32(entryRva), offsetHex: formatHex32(optOffset + 16) });
    if (subsystem > 0) {
      provenFacts.push({
        label: 'Subsistema declarado',
        value: SUBSYSTEM_NAMES[subsystem] ?? `Subsistema ${subsystem}`,
        offsetHex: formatHex32(optOffset + 68)
      });
    }

    const dataDirOffset = optOffset + (format === 'PE32+' ? 112 : 96);
    if (reader.hasRange(dataDirOffset, 16)) {
      exportRva = reader.readUint32LE(dataDirOffset) ?? 0;
      importRva = reader.readUint32LE(dataDirOffset + 8) ?? 0;
    }
  }

  const secTableOffset = optOffset + optHeaderSize;
  const safeNumSections = Math.min(numSections, 96);
  for (let i = 0; i < safeNumSections; i++) {
    const off = secTableOffset + i * 40;
    if (!reader.hasRange(off, 40)) {
      validationIssues.push({
        severity: 'advertencia',
        code: 'PE_SECTION_OOB',
        message: `La tabla de secciones PE termina antes de alcanzar la sección ${i}.`
      });
      break;
    }
    const name = reader.readAscii(off, 8).replace(/\./g, '').trim() || `sec${i}`;
    const virtualSize = reader.readUint32LE(off + 8) ?? 0;
    const virtualAddress = reader.readUint32LE(off + 12) ?? 0;
    const rawSize = reader.readUint32LE(off + 16) ?? 0;
    const rawOffset = reader.readUint32LE(off + 20) ?? 0;
    const secChars = reader.readUint32LE(off + 36) ?? 0;

    rawSections.push({ name, virtualSize, virtualAddress, rawSize, rawOffset, characteristics: secChars });
    sections.push({
      name: reader.readAscii(off, 8).trim() || `.sec${i}`,
      virtualAddress: formatHex32(virtualAddress),
      rawSize,
      rawOffset: formatHex32(rawOffset),
      flags: formatHex32(secChars)
    });
  }

  if (importRva > 0) {
    const impOffset = rvaToOffset(importRva, rawSections);
    if (impOffset !== null && reader.hasRange(impOffset, 20)) {
      for (let i = 0; i < 64; i++) {
        const descOff = impOffset + i * 20;
        if (!reader.hasRange(descOff, 20)) break;

        const origFirstThunk = reader.readUint32LE(descOff) ?? 0;
        const nameRva = reader.readUint32LE(descOff + 12) ?? 0;
        const firstThunk = reader.readUint32LE(descOff + 16) ?? 0;
        if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

        const nameOff = rvaToOffset(nameRva, rawSections);
        const dllName = nameOff !== null ? reader.readNullTerminatedAscii(nameOff, 128) : null;
        if (!dllName) continue;

        const thunkRva = origFirstThunk !== 0 ? origFirstThunk : firstThunk;
        const thunkOff = rvaToOffset(thunkRva, rawSections);
        const functions: string[] = [];

        if (thunkOff !== null) {
          const step = format === 'PE32+' ? 8 : 4;
          for (let j = 0; j < 32; j++) {
            const entryPos = thunkOff + j * step;
            if (!reader.hasRange(entryPos, step)) break;
            const low = reader.readUint32LE(entryPos) ?? 0;
            const high = step === 8 ? reader.readUint32LE(entryPos + 4) ?? 0 : 0;
            if (low === 0 && high === 0) break;
            const isOrdinal = step === 8 ? (high & 0x80000000) !== 0 : (low & 0x80000000) !== 0;
            if (isOrdinal) {
              functions.push(`Ordinal #${low & 0xffff}`);
            } else {
              const hintNameOff = rvaToOffset(low, rawSections);
              if (hintNameOff !== null && reader.hasRange(hintNameOff + 2, 1)) {
                const fnName = reader.readNullTerminatedAscii(hintNameOff + 2, 128);
                if (fnName) functions.push(fnName);
              }
            }
          }
        }

        imports.push({
          library: dllName,
          functions: functions.length > 0 ? functions : ['Importación por thunk'],
          classification: classifyDllImport(dllName)
        });
      }
    } else {
      validationIssues.push({
        severity: 'advertencia',
        code: 'PE_IMPORTS_OUT_OF_SLICE',
        message: `La tabla de importaciones (RVA ${formatHex32(importRva)}) se encuentra fuera del bloque inicial inspeccionado.`
      });
    }
  }

  if (exportRva > 0) {
    const expOffset = rvaToOffset(exportRva, rawSections);
    if (expOffset !== null && reader.hasRange(expOffset, 40)) {
      const numNames = Math.min(reader.readUint32LE(expOffset + 24) ?? 0, 64);
      const addrOfNamesRva = reader.readUint32LE(expOffset + 32) ?? 0;
      const namesOff = rvaToOffset(addrOfNamesRva, rawSections);
      if (namesOff !== null) {
        for (let i = 0; i < numNames; i++) {
          if (!reader.hasRange(namesOff + i * 4, 4)) break;
          const fnRva = reader.readUint32LE(namesOff + i * 4) ?? 0;
          const fnOff = rvaToOffset(fnRva, rawSections);
          if (fnOff !== null) {
            const fnName = reader.readNullTerminatedAscii(fnOff, 128);
            if (fnName) exports.push(fnName);
          }
        }
      }
    }
  }

  const strings = reader.extractPrintableStrings(5, 64);
  const importNamesLower = imports.map((i) => i.library.toLowerCase());
  const hasSeriesImports = importNamesLower.some(
    (n) => n.includes('_xs.dll') || n.includes('dstorage_xs') || n.includes('xgameplatform')
  );
  const hasXboxOneImports = importNamesLower.some(
    (n) => n.includes('d3d12_x.dll') || n.includes('d3d11_x.dll') || n.includes('xg_x.dll')
  );
  const hasGdkShared = importNamesLower.some((n) => n.includes('xgameruntime'));

  const consoleStringHits = strings.filter((s) =>
    /d3d12_xs\.dll|xg_xs\.dll|dstorage_xs\.dll|d3d12_x\.dll|d3d11_x\.dll|xg_x\.dll|XGameRuntime|Xbox\.Scarlett|Xbox\.Durango|Anaconda|Lockhart/i.test(
      s
    )
  );

  let generation: XboxGeneration = 'Windows PC (x86/x64)';
  if (machine === 0x01f2) {
    generation = 'Xbox 360';
    generationEvidence.push('Campo COFF Machine 0x01F2 (PowerPC Xbox 360)');
  } else if (hasSeriesImports || consoleStringHits.some((s) => /_xs\.dll|Scarlett/i.test(s))) {
    if (consoleStringHits.some((s) => /Lockhart|SeriesS/i.test(s))) {
      generation = 'Xbox Series S';
      generationEvidence.push('Identificador Lockhart / Series S y librerías *_xs.dll');
    } else if (consoleStringHits.some((s) => /Anaconda|SeriesX/i.test(s))) {
      generation = 'Xbox Series X';
      generationEvidence.push('Identificador Anaconda / Series X y librerías *_xs.dll');
    } else {
      generation = 'Xbox Series X|S';
      generationEvidence.push('Importaciones GDK Gen9 (*_xs.dll / dstorage_xs.dll)');
    }
  } else if (hasXboxOneImports || consoleStringHits.some((s) => /d3d12_x|d3d11_x|xg_x|Durango/i.test(s))) {
    generation = 'Xbox One';
    generationEvidence.push('Importaciones de consola Gen8 (d3d12_x.dll / d3d11_x.dll / xg_x.dll)');
  } else if (subsystem === 14 || hasGdkShared) {
    generation = 'Xbox Series X|S';
    generationEvidence.push(
      subsystem === 14
        ? 'Subsistema PE 14 (Xbox Consola)'
        : 'Enlace con runtime GDK (XGameRuntime.dll)'
    );
  } else {
    generationEvidence.push(`Cabecera PE ${format} (${architecture}) sin APIs exclusivas de consola`);
  }

  if (consoleStringHits.length > 0 && !hasSeriesImports && !hasXboxOneImports) {
    inferences.push({
      claim: `Referencias GDK/consola detectadas en cadenas (${consoleStringHits.join(', ')}).`,
      basis: 'Escaneo de cadenas ASCII fuera de la tabla IMAGE_IMPORT_DESCRIPTOR.',
      confidence: 'media'
    });
  }

  if (generation === 'Windows PC (x86/x64)') {
    inferences.push({
      claim: 'Binario PE estructurado para arquitectura Windows estándar sin dependencias exclusivas de consola detectadas en cabecera.',
      basis: `Machine ${architecture} y subsistema ${SUBSYSTEM_NAMES[subsystem] ?? subsystem}.`,
      confidence: imports.length > 0 ? 'alta' : 'media'
    });
  }

  return {
    format,
    generation,
    generationEvidence,
    isMalformed: false,
    architecture,
    endianness,
    provenFacts,
    inferences,
    sections,
    imports,
    exports,
    validationIssues
  };
}
