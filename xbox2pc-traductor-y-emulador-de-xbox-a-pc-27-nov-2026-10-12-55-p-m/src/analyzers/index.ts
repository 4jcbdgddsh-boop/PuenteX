import {
  AnalyzedFileResult,
  BinaryFormat,
  CompatibilityCategory,
  ImportEntry,
  InferenceNote,
  PackageSummary,
  ProvenFact,
  SectionInfo,
  ValidationIssue,
  XboxGeneration
} from '../types/puentex';
import { SafeBinaryReader } from './binaryReader';
import { analyzeConfigFile } from './configAnalyzer';
import { classifyCompatibility } from './compatibilityEngine';
import { analyzePe } from './peAnalyzer';
import { analyzeXbe } from './xbeAnalyzer';
import { analyzeXex } from './xexAnalyzer';
import { analyzeContainer } from './xvdAnalyzer';
export { analyzeXboxSeriesPackage } from './xboxSeriesAnalyzer';

function createSyntheticPe64(
  importsSpec: { library: string; fnName: string }[],
  extraAsciiTag = ''
): ArrayBuffer {
  const buf = new Uint8Array(1536);
  const view = new DataView(buf.buffer);
  buf[0] = 0x4d; // M
  buf[1] = 0x5a; // Z
  view.setUint32(0x3c, 0x80, true); // e_lfanew = 0x80
  buf.set([0x50, 0x45, 0x00, 0x00], 0x80); // PE\0\0
  view.setUint16(0x84, 0x8664, true); // AMD64
  view.setUint16(0x86, 1, true); // 1 section
  view.setUint16(0x94, 0xf0, true); // Optional header size = 240 (PE32+)
  view.setUint16(0x98, 0x020b, true); // PE32+ magic
  view.setUint32(0xa8, 0x1000, true); // EntryPoint RVA
  view.setUint16(0xdc, 14, true); // Subsystem = 14 (Xbox)

  // DataDirectory[1] = Import Table RVA at optOffset (0x98) + 120 = 0x110
  view.setUint32(0x98 + 120, 0x2000, true);
  view.setUint32(0x98 + 124, Math.max(40, (importsSpec.length + 1) * 20), true);

  // Section 0 (.rdata) at 0x188: RVA 0x2000 -> RawOffset 0x220
  const rdataName = '.rdata\0\0';
  for (let i = 0; i < rdataName.length; i++) buf[0x188 + i] = rdataName.charCodeAt(i);
  view.setUint32(0x188 + 8, 0x3a0, true); // VirtualSize
  view.setUint32(0x188 + 12, 0x2000, true); // VirtualAddress
  view.setUint32(0x188 + 16, 0x3a0, true); // RawSize
  view.setUint32(0x188 + 20, 0x220, true); // RawOffset

  // Layout inside .rdata (starts at offset 0x220, RVA 0x2000):
  // Descriptors at 0x220 .. 0x220 + (N+1)*20
  // Thunks + Strings start at offset 0x280 (RVA 0x2060)
  let cursorOff = 0x2a0;
  importsSpec.forEach((imp, idx) => {
    const descOff = 0x220 + idx * 20;
    const thunkOff = cursorOff;
    const thunkRva = 0x2000 + (thunkOff - 0x220);
    cursorOff += 16; // 2x 64-bit thunks (1 entry + null terminator)

    const dllOff = cursorOff;
    const dllRva = 0x2000 + (dllOff - 0x220);
    const dllStr = `${imp.library}\0`;
    for (let i = 0; i < dllStr.length; i++) buf[dllOff + i] = dllStr.charCodeAt(i);
    cursorOff += dllStr.length + 2;

    const hintNameOff = cursorOff;
    const hintNameRva = 0x2000 + (hintNameOff - 0x220);
    const fnStr = `${imp.fnName}\0`;
    // 2 bytes Hint = 0, then ASCII function name
    for (let i = 0; i < fnStr.length; i++) buf[hintNameOff + 2 + i] = fnStr.charCodeAt(i);
    cursorOff += 2 + fnStr.length + 4;

    view.setUint32(descOff + 0, thunkRva, true); // OriginalFirstThunk
    view.setUint32(descOff + 12, dllRva, true); // Name RVA
    view.setUint32(descOff + 16, thunkRva, true); // FirstThunk
    view.setUint32(thunkOff, hintNameRva, true); // Thunk[0] -> Hint/Name
  });

  if (extraAsciiTag) {
    const tag = `${extraAsciiTag}\0`;
    for (let i = 0; i < tag.length && cursorOff + i < buf.length; i++) {
      buf[cursorOff + i] = tag.charCodeAt(i);
    }
  }

  return buf.buffer;
}

function createSyntheticXvd(options: {
  encrypted: boolean;
  formatVersion: number;
  tag?: string;
}): ArrayBuffer {
  const buf = new Uint8Array(1024);
  const view = new DataView(buf.buffer);
  const sig = 'msft-xvd';
  for (let i = 0; i < sig.length; i++) buf[0x200 + i] = sig.charCodeAt(i);
  view.setUint32(0x208, options.encrypted ? 0x00000000 : 0x00000004, true); // VolumeFlags (bit 2 = unencrypted)
  view.setUint32(0x20c, options.formatVersion, true); // FormatVersion
  // Synthetic ContentID GUID at 0x220
  buf.set([0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], 0x220);
  view.setUint32(0x264, 0x00000100, true); // UserDataLength
  view.setUint32(0x268, 0x00000000, true); // EmbeddedXvdLength
  if (options.tag) {
    const tag = `${options.tag}\0`;
    for (let i = 0; i < tag.length && 0x300 + i < buf.length; i++) {
      buf[0x300 + i] = tag.charCodeAt(i);
    }
  }
  return buf.buffer;
}

export async function analyzeRawBuffer(
  buffer: ArrayBuffer,
  name: string,
  relativePath: string,
  totalFileSize?: number
): Promise<AnalyzedFileResult> {
  const reader = new SafeBinaryReader(buffer, totalFileSize ?? buffer.byteLength);
  const lower = name.toLowerCase();
  const magic4 = reader.readAscii(0, 4);
  const magic2 = reader.readAscii(0, 2);
  const magicHex = reader.formatMagicHex(4);

  let format: BinaryFormat = 'UNKNOWN';
  let generation: XboxGeneration = 'Desconocido';
  let generationEvidence: string[] = [];
  let architecture = 'Desconocida';
  let endianness: 'Little-Endian' | 'Big-Endian' | 'N/A' = 'N/A';
  let isMalformed = false;
  let isEncryptedOrSigned = false;
  let provenFacts: ProvenFact[] = [];
  let inferences: InferenceNote[] = [];
  let sections: SectionInfo[] = [];
  let imports: ImportEntry[] = [];
  let exports: string[] = [];
  let validationIssues: ValidationIssue[] = [];
  let rawConfigText: string | undefined;
  let adaptedConfigText: string | undefined;

  // Empty file check
  if (reader.totalSize === 0) {
    isMalformed = true;
    format = 'MALFORMED';
    validationIssues.push({
      severity: 'error',
      code: 'EMPTY_FILE',
      message: 'El archivo tiene 0 bytes y no contiene cabeceras.'
    });
  }
  // 1. Route by verified magic bytes first, then extension for format-specific validation
  else if (magic4 === 'XBEH' || lower.endsWith('.xbe')) {
    const res = analyzeXbe(reader);
    format = res.isMalformed ? 'MALFORMED' : 'XBE';
    generation = res.isMalformed ? 'Desconocido' : 'Xbox Original';
    if (!res.isMalformed) {
      generationEvidence.push('Cabecera binaria XBEH (Xbox Executable de Xbox Original)');
    }
    architecture = res.architecture;
    endianness = res.endianness;
    isMalformed = res.isMalformed;
    isEncryptedOrSigned = res.isEncryptedOrSigned;
    provenFacts = res.provenFacts;
    inferences = res.inferences;
    sections = res.sections;
    imports = res.imports;
    validationIssues = res.validationIssues;
  } else if (magic4 === 'XEX2' || magic4 === 'XEX1' || lower.endsWith('.xex')) {
    const res = analyzeXex(reader);
    format = res.format;
    generation = res.isMalformed ? 'Desconocido' : 'Xbox 360';
    if (!res.isMalformed) {
      generationEvidence.push(`Cabecera ${res.format} PowerPC Big-Endian (Xbox 360)`);
    }
    architecture = res.architecture;
    endianness = res.endianness;
    isMalformed = res.isMalformed;
    isEncryptedOrSigned = res.isEncryptedOrSigned;
    provenFacts = res.provenFacts;
    inferences = res.inferences;
    sections = res.sections;
    imports = res.imports;
    validationIssues = res.validationIssues;
  } else if (magic2 === 'MZ' || lower.endsWith('.exe') || lower.endsWith('.dll')) {
    const res = analyzePe(reader);
    format = res.format;
    generation = res.generation;
    generationEvidence = res.generationEvidence;
    architecture = res.architecture;
    endianness = res.endianness;
    isMalformed = res.isMalformed;
    provenFacts = res.provenFacts;
    inferences = res.inferences;
    sections = res.sections;
    imports = res.imports;
    exports = res.exports;
    validationIssues = res.validationIssues;
  } else if (
    lower.endsWith('.xvd') ||
    lower.endsWith('.xvc') ||
    lower.endsWith('.msixvc') ||
    lower.endsWith('.iso')
  ) {
    const res = analyzeContainer(reader, name);
    format = res.format;
    generation = res.generation;
    generationEvidence = res.generationEvidence;
    architecture = res.architecture;
    isMalformed = res.isMalformed;
    isEncryptedOrSigned = res.isEncryptedOrSigned;
    provenFacts = res.provenFacts;
    inferences = res.inferences;
    validationIssues = res.validationIssues;
  } else if (
    lower === 'microsoftgame.config' ||
    lower === 'appxmanifest.xml' ||
    lower.endsWith('.config') ||
    lower.endsWith('.xml') ||
    lower.endsWith('.ini')
  ) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(reader.bytes);
    const res = analyzeConfigFile(text, name);
    format = res.isMalformed ? 'MALFORMED' : 'XML_CONFIG';
    generation = res.generation;
    generationEvidence = res.generationEvidence;
    architecture = 'Configuración / Manifiesto';
    isMalformed = res.isMalformed;
    provenFacts = res.provenFacts;
    inferences = res.inferences;
    validationIssues = res.validationIssues;
    rawConfigText = res.rawText;
    adaptedConfigText = res.adaptedText;
  } else if (
    lower.endsWith('.xma') ||
    lower.endsWith('.xwb') ||
    lower.endsWith('.xsb') ||
    lower.endsWith('.dds') ||
    lower.endsWith('.xpr') ||
    lower.endsWith('.hlsl') ||
    lower.endsWith('.fx') ||
    lower.endsWith('.pak') ||
    lower.endsWith('.utoc') ||
    lower.endsWith('.ucas') ||
    lower.endsWith('.wem') ||
    lower.endsWith('.bank')
  ) {
    format = 'ASSET';
    generation = lower.endsWith('.xpr')
      ? 'Xbox Original'
      : lower.endsWith('.xma') || lower.endsWith('.xwb') || lower.endsWith('.xsb')
      ? 'Xbox 360'
      : 'Recurso / Datos';
    if (lower.endsWith('.xpr')) generationEvidence.push('Formato de textura Xbox Packed Resource (.xpr)');
    if (lower.endsWith('.xma')) generationEvidence.push('Audio Xbox Media Audio (.xma)');
    architecture = 'Recurso multimedia / shader / paquete de motor';
    provenFacts.push({ label: 'Tipo de recurso', value: lower.split('.').pop()?.toUpperCase() || 'ASSET' });
  } else {
    format = 'UNKNOWN';
    generation = 'Recurso / Datos';
    architecture = 'Formato no catalogado';
    provenFacts.push({ label: 'Firma inicial', value: magicHex });
  }

  const compatibility = classifyCompatibility({
    fileName: name,
    format,
    generation,
    architecture,
    isMalformed,
    isEncryptedOrSigned,
    imports,
    validationIssues,
    adaptedConfigText
  });

  return {
    id: `${relativePath}-${reader.totalSize}-${Math.random().toString(36).slice(2, 7)}`,
    name,
    relativePath,
    size: reader.totalSize,
    format,
    generation,
    generationEvidence,
    architecture,
    endianness,
    magicHex,
    isEncryptedOrSigned,
    isMalformed,
    provenFacts,
    inferences,
    sections,
    imports,
    exports,
    validationIssues,
    hexPreview: reader.toHexPreview(192),
    extractedStrings: reader.extractPrintableStrings(5, 48),
    rawConfigText,
    adaptedConfigText,
    compatibility
  };
}

export async function analyzeFileObject(file: File, relativePath?: string): Promise<AnalyzedFileResult> {
  // Read up to 2 MB slice safely so headers, section tables, import tables, and XVD/ISO descriptors are covered
  const maxSlice = Math.min(file.size, 2 * 1024 * 1024);
  const buffer = await file.slice(0, maxSlice).arrayBuffer();
  const path =
    relativePath ||
    (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
    file.name;
  return analyzeRawBuffer(buffer, file.name, path, file.size);
}

export function summarizePackage(results: AnalyzedFileResult[]): PackageSummary {
  const totalBytes = results.reduce((acc, r) => acc + r.size, 0);
  const malformedCount = results.filter((r) => r.isMalformed).length;

  const entryFile =
    results.find((r) => r.format === 'XEX2' || r.format === 'XEX1' || r.format === 'XBE') ??
    results.find((r) => (r.format === 'PE32' || r.format === 'PE32+') && !r.name.toLowerCase().endsWith('.dll')) ??
    results[0] ??
    null;

  let packageName = 'Paquete_Xbox';
  const configWithTitle = results.find((r) =>
    r.provenFacts.some((f) => f.label === 'Título visible' || f.label === 'Nombre interno del título')
  );
  if (configWithTitle) {
    const fact = configWithTitle.provenFacts.find(
      (f) => f.label === 'Título visible' || f.label === 'Nombre interno del título'
    );
    if (fact?.value) packageName = fact.value;
  } else if (results[0]?.relativePath.includes('/')) {
    packageName = results[0].relativePath.split('/')[0];
  } else if (entryFile) {
    packageName = entryFile.name.replace(/\.[^.]+$/, '');
  }

  const primaryGeneration: XboxGeneration = entryFile?.generation ?? 'Desconocido';
  const primaryCategory: CompatibilityCategory =
    entryFile?.compatibility.category ?? 'Información insuficiente';

  const missingSet = new Set<string>();
  const funcSet = new Set<string>();
  for (const r of results) {
    r.compatibility.missingDependencies.forEach((d) => missingSet.add(d));
    r.compatibility.functionsNeedingImplementation.forEach((fn) => funcSet.add(fn));
  }

  return {
    packageName,
    primaryGeneration,
    primaryCategory,
    entryFile,
    totalFiles: results.length,
    totalBytes,
    malformedCount,
    allMissingDependencies: Array.from(missingSet),
    allFunctionsToImplement: Array.from(funcSet)
  };
}

/**
 * Generates clean, specification-compliant synthetic binary samples ONLY for automated unit tests
 * and laboratory inspection (explicitly NOT playable games).
 */
export function buildSyntheticTestSamples(): {
  xex2Buffer: ArrayBuffer;
  xbeBuffer: ArrayBuffer;
  peXboxBuffer: ArrayBuffer;
  malformedBuffer: ArrayBuffer;
  configText: string;
} {
  // 1. Valid synthetic XEX2 (512 bytes) with Execution Info + Import Libraries + Entry Point
  const xex = new Uint8Array(512);
  const xexView = new DataView(xex.buffer);
  xex.set([0x58, 0x45, 0x58, 0x32], 0); // "XEX2"
  xexView.setUint32(4, 0x00000001, false);
  xexView.setUint32(8, 0x00000200, false);
  xexView.setUint32(16, 0x00000180, false);
  xexView.setUint32(20, 3, false);

  xexView.setUint32(24, 0x00010100, false);
  xexView.setUint32(28, 0x82001234, false);

  xexView.setUint32(32, 0x00040006, false);
  xexView.setUint32(36, 0x00000060, false);
  xexView.setUint32(0x60 + 12, 0x4d5307e6, false);

  xexView.setUint32(40, 0x000002ff, false);
  xexView.setUint32(44, 0x00000090, false);
  const libStrings = 'xboxkrnl.exe\0xam.xex\0';
  xexView.setUint32(0x90, 12 + libStrings.length, false);
  xexView.setUint32(0x94, libStrings.length, false);
  xexView.setUint32(0x98, 2, false);
  for (let i = 0; i < libStrings.length; i++) {
    xex[0x9c + i] = libStrings.charCodeAt(i);
  }

  // 2. Valid synthetic XBEH (1024 bytes) with Certificate TitleName & 1 Section
  const xbe = new Uint8Array(1024);
  const xbeView = new DataView(xbe.buffer);
  const baseAddr = 0x00010000;
  xbe.set([0x58, 0x42, 0x45, 0x48], 0);
  xbeView.setUint32(0x104, baseAddr, true);
  xbeView.setUint32(0x108, 0x00000200, true);
  xbeView.setUint32(0x10c, 0x00000400, true);
  xbeView.setUint32(0x118, baseAddr + 0x180, true);
  xbeView.setUint32(0x11c, 1, true);
  xbeView.setUint32(0x120, baseAddr + 0x260, true);
  xbeView.setUint32(0x128, (0x00010300 ^ 0xa8fc57ab) >>> 0, true);
  xbeView.setUint32(0x158, (0x00010340 ^ 0x5b6d40b6) >>> 0, true);
  xbeView.setUint32(0x180 + 0x08, 0x4d530004, true);
  const xbeTitle = 'Muestra Xbox Original';
  for (let i = 0; i < xbeTitle.length; i++) {
    xbeView.setUint16(0x180 + 0x0c + i * 2, xbeTitle.charCodeAt(i), true);
  }
  xbeView.setUint32(0x260 + 0x04, baseAddr + 0x300, true);
  xbeView.setUint32(0x260 + 0x14, baseAddr + 0x2b0, true);
  const secName = '.text\0';
  for (let i = 0; i < secName.length; i++) xbe[0x2b0 + i] = secName.charCodeAt(i);

  // 3. Valid synthetic PE32+ (x86_64) for Xbox One importing d3d12_x.dll
  const peXboxBuffer = createSyntheticPe64([
    { library: 'd3d12_x.dll', fnName: 'D3D12CreateDeviceX' }
  ]);

  // 4. Malformed truncated PE header
  const malformed = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]);

  const configText = `<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="1">
  <Identity Name="ProyectoMuestraXbox" Publisher="CN=TestPublisher" Version="1.0.0.0" />
  <ShellVisuals DefaultDisplayName="Proyecto Muestra Xbox" />
  <ExecutableList>
    <Executable Name="default.xex" TargetDeviceFamily="Xbox.Scarlett" />
  </ExecutableList>
</Game>`;

  return {
    xex2Buffer: xex.buffer,
    xbeBuffer: xbe.buffer,
    peXboxBuffer,
    malformedBuffer: malformed.buffer,
    configText
  };
}

export function buildXboxOneAndSeriesLabSamples(): {
  seriesX: { name: string; path: string; buffer: ArrayBuffer }[];
  seriesS: { name: string; path: string; buffer: ArrayBuffer }[];
  xboxOne: { name: string; path: string; buffer: ArrayBuffer }[];
  xvdDamagedAndEncrypted: { name: string; path: string; buffer: ArrayBuffer }[];
} {
  const enc = new TextEncoder();

  // 1. Xbox Series X synthetic lab package (Anaconda + d3d12_xs.dll + dstorage_xs.dll + XVD v3 unencrypted)
  const sxConfig = `<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="1">
  <Identity Name="LabSample.SeriesX.Anaconda" Publisher="CN=PuenteXLab" Version="1.2.0.0" />
  <ShellVisuals DefaultDisplayName="Muestra Sintética Series X (Laboratorio)" />
  <StoreId>9NLABSERIESX</StoreId>
  <DesktopRegistration Allowed="false" />
  <VirtualMachine MemorySizeMB="10240" />
  <ExecutableList>
    <Executable Name="LabSeriesX.exe" TargetDeviceFamily="Xbox.Scarlett" TargetHardware="Anaconda" />
  </ExecutableList>
</Game>`;

  const sxExe = createSyntheticPe64(
    [
      { library: 'd3d12_xs.dll', fnName: 'D3D12CreateDeviceXS' },
      { library: 'dstorage_xs.dll', fnName: 'DStorageGetFactoryXS' },
      { library: 'XGameRuntime.dll', fnName: 'XGameRuntimeInitialize' }
    ],
    'Xbox.Scarlett Anaconda'
  );
  const sxXvd = createSyntheticXvd({ encrypted: false, formatVersion: 3, tag: 'Xbox.Scarlett Anaconda' });
  const sxAudio = new Uint8Array(64).buffer;

  // 2. Xbox Series S synthetic lab package (Lockhart + xg_xs.dll + XGameRuntime.dll)
  const ssConfig = `<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="1">
  <Identity Name="LabSample.SeriesS.Lockhart" Publisher="CN=PuenteXLab" Version="1.0.4.0" />
  <ShellVisuals DefaultDisplayName="Muestra Sintética Series S (Laboratorio)" />
  <StoreId>9NLABSERIESS</StoreId>
  <ExecutableList>
    <Executable Name="LabSeriesS.exe" TargetDeviceFamily="Xbox.Scarlett" TargetHardware="Lockhart" />
  </ExecutableList>
</Game>`;

  const ssExe = createSyntheticPe64(
    [
      { library: 'xg_xs.dll', fnName: 'XGCreateTexture2DComputerXS' },
      { library: 'XGameRuntime.dll', fnName: 'XUserAddAsync' }
    ],
    'Xbox.Scarlett Lockhart'
  );

  // 3. Xbox One synthetic lab package (Durango + d3d12_x.dll + xg_x.dll)
  const xoneConfig = `<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="0">
  <Identity Name="LabSample.XboxOne.Durango" Publisher="CN=PuenteXLab" Version="1.0.0.0" />
  <ShellVisuals DefaultDisplayName="Muestra Sintética Xbox One (Laboratorio)" />
  <ExecutableList>
    <Executable Name="LabXboxOne.exe" TargetDeviceFamily="Xbox.Durango" />
  </ExecutableList>
</Game>`;

  const xoneExe = createSyntheticPe64(
    [
      { library: 'd3d12_x.dll', fnName: 'D3D12CreateDeviceX' },
      { library: 'xg_x.dll', fnName: 'XGCreateTexture2DComputer' }
    ],
    'Xbox.Durango'
  );

  // 4. Encrypted XVD + Truncated XVD
  const xvdEncrypted = createSyntheticXvd({ encrypted: true, formatVersion: 3, tag: 'Xbox.Scarlett' });
  const xvdTruncated = new Uint8Array(256).buffer;

  return {
    seriesX: [
      { name: 'LabSeriesX.exe', path: 'Lab_SeriesX/LabSeriesX.exe', buffer: sxExe },
      { name: 'MicrosoftGame.config', path: 'Lab_SeriesX/MicrosoftGame.config', buffer: enc.encode(sxConfig).buffer },
      { name: 'paquete_seriesx.xvd', path: 'Lab_SeriesX/paquete_seriesx.xvd', buffer: sxXvd },
      { name: 'audio_muestra.wem', path: 'Lab_SeriesX/audio_muestra.wem', buffer: sxAudio }
    ],
    seriesS: [
      { name: 'LabSeriesS.exe', path: 'Lab_SeriesS/LabSeriesS.exe', buffer: ssExe },
      { name: 'MicrosoftGame.config', path: 'Lab_SeriesS/MicrosoftGame.config', buffer: enc.encode(ssConfig).buffer }
    ],
    xboxOne: [
      { name: 'LabXboxOne.exe', path: 'Lab_XboxOne/LabXboxOne.exe', buffer: xoneExe },
      { name: 'MicrosoftGame.config', path: 'Lab_XboxOne/MicrosoftGame.config', buffer: enc.encode(xoneConfig).buffer }
    ],
    xvdDamagedAndEncrypted: [
      { name: 'comercial_cifrado.xvd', path: 'Lab_XVD_Errors/comercial_cifrado.xvd', buffer: xvdEncrypted },
      { name: 'truncado_incompleto.xvd', path: 'Lab_XVD_Errors/truncado_incompleto.xvd', buffer: xvdTruncated }
    ]
  };
}

export async function collectFilesFromDataTransfer(
  items: DataTransferItemList
): Promise<{ file: File; path: string }[]> {
  const results: { file: File; path: string }[] = [];

  async function traverseEntry(entry: FileSystemEntry, prefix = ''): Promise<void> {
    if (entry.isFile) {
      const fileEntry = entry as FileSystemFileEntry;
      await new Promise<void>((resolve) => {
        fileEntry.file(
          (file) => {
            results.push({ file, path: prefix ? `${prefix}/${file.name}` : file.name });
            resolve();
          },
          () => resolve()
        );
      });
    } else if (entry.isDirectory) {
      const dirEntry = entry as FileSystemDirectoryEntry;
      const reader = dirEntry.createReader();
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;

      const readAll = async (): Promise<FileSystemEntry[]> => {
        const all: FileSystemEntry[] = [];
        let batch: FileSystemEntry[] = [];
        do {
          batch = await new Promise<FileSystemEntry[]>((resolve) => {
            reader.readEntries(
              (entries) => resolve(entries),
              () => resolve([])
            );
          });
          all.push(...batch);
        } while (batch.length > 0);
        return all;
      };

      const children = await readAll();
      for (const child of children) {
        await traverseEntry(child, nextPrefix);
      }
    }
  }

  const entries: FileSystemEntry[] = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
    if (entry) {
      entries.push(entry);
    } else {
      const file = item.getAsFile();
      if (file) results.push({ file, path: file.name });
    }
  }

  for (const entry of entries) {
    await traverseEntry(entry);
  }

  return results;
}
