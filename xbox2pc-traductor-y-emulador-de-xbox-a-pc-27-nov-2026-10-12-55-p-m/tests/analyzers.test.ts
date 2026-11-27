import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeRawBuffer,
  analyzeXboxSeriesPackage,
  buildSyntheticTestSamples,
  buildXboxOneAndSeriesLabSamples,
  summarizePackage
} from '../src/analyzers/index.ts';
import { generateAllReports, sanitizeWindowsPath } from '../src/generators/reportGenerator.ts';
import { buildAdaptationPlan } from '../src/adaptation/adaptationEngine.ts';
import { EmulatorConfig } from '../src/types/puentex.ts';

const DEFAULT_EMU_CFG: EmulatorConfig = {
  xeniaPath: 'C:\\Emulators\\Xenia\\xenia_canary.exe',
  xeniaBackend: 'vulkan',
  cxbxPath: 'C:\\Emulators\\Cxbx\\cxbx.exe',
  cxbxVideoBackend: 'd3d9',
  requireConfirmationBeforeLaunch: true
};

test('Analiza cabecera XEX2 (Xbox 360 PowerPC Big-Endian) y detecta importaciones', async () => {
  const { xex2Buffer } = buildSyntheticTestSamples();
  const originalCopy = new Uint8Array(xex2Buffer.slice(0));

  const res = await analyzeRawBuffer(xex2Buffer, 'default.xex', 'Juego360/default.xex');
  assert.equal(res.format, 'XEX2');
  assert.equal(res.generation, 'Xbox 360');
  assert.equal(res.endianness, 'Big-Endian');
  assert.match(res.architecture, /PowerPC/);
  assert.equal(res.isMalformed, false);
  assert.equal(res.compatibility.category, 'Requiere emulación o un entorno compatible');
  assert.equal(res.compatibility.recommendedEmulator, 'Xenia');
  assert.equal(res.compatibility.canGenerateWin32ShimTemplate, false);
  assert.ok(res.imports.some((i) => i.library === 'xboxkrnl.exe'));
  assert.ok(res.provenFacts.some((f) => f.label.includes('Title ID') && f.value.includes('4D5307E6')));

  // Verifica que el buffer original no sufrio modificaciones
  assert.deepEqual(new Uint8Array(xex2Buffer), originalCopy);
});

test('Analiza cabecera XBEH (Xbox Original x86) y extrae titulo UTF-16LE', async () => {
  const { xbeBuffer } = buildSyntheticTestSamples();
  const res = await analyzeRawBuffer(xbeBuffer, 'default.xbe', 'XboxOrig/default.xbe');

  assert.equal(res.format, 'XBE');
  assert.equal(res.generation, 'Xbox Original');
  assert.equal(res.endianness, 'Little-Endian');
  assert.equal(res.isMalformed, false);
  assert.equal(res.compatibility.category, 'Requiere emulación o un entorno compatible');
  assert.equal(res.compatibility.recommendedEmulator, 'Cxbx-Reloaded');
  assert.ok(res.provenFacts.some((f) => f.value === 'Muestra Xbox Original'));
  assert.ok(res.provenFacts.some((f) => f.label.includes('Entry Point decodificado') && f.value === '0x00010300'));
  assert.ok(res.sections.some((s) => s.name === '.text'));
});

test('Analiza PE32+ con tabla real IMAGE_IMPORT_DESCRIPTOR y detecta d3d12_x.dll (Xbox One)', async () => {
  const { peXboxBuffer } = buildSyntheticTestSamples();
  const res = await analyzeRawBuffer(peXboxBuffer, 'GameXbox.exe', 'Durango/GameXbox.exe');

  assert.equal(res.format, 'PE32+');
  assert.equal(res.generation, 'Xbox One');
  assert.equal(res.endianness, 'Little-Endian');
  assert.equal(res.isMalformed, false);
  assert.equal(res.compatibility.category, 'Adaptable mediante código fuente');
  assert.ok(res.imports.some((i) => i.library === 'd3d12_x.dll' && i.functions.includes('D3D12CreateDeviceX')));
  assert.equal(res.compatibility.canGenerateWin32ShimTemplate, true);
});

test('Detecta archivo PE truncado o dañado sin lanzar excepciones', async () => {
  const { malformedBuffer } = buildSyntheticTestSamples();
  const res = await analyzeRawBuffer(malformedBuffer, 'roto.exe', 'roto.exe');

  assert.equal(res.format, 'MALFORMED');
  assert.equal(res.isMalformed, true);
  assert.equal(res.compatibility.category, 'No compatible');
  assert.ok(res.validationIssues.some((v) => v.severity === 'error'));
  assert.equal(res.compatibility.canGenerateLaunchScript, false);
});

test('Detecta archivo vacio (0 bytes) y contenedor XVD sin cifrar vs cifrado', async () => {
  const emptyBuf = new ArrayBuffer(0);
  const emptyRes = await analyzeRawBuffer(emptyBuf, 'vacio.xex', 'vacio.xex');
  assert.equal(emptyRes.isMalformed, true);
  assert.equal(emptyRes.compatibility.category, 'No compatible');

  const xvd = new Uint8Array(0x300);
  const sig = 'msft-xvd';
  for (let i = 0; i < sig.length; i++) xvd[0x200 + i] = sig.charCodeAt(i);
  // VolumeFlags = 0 (encrypted)
  const xvdRes = await analyzeRawBuffer(xvd.buffer, 'juego.xvd', 'juego.xvd');
  assert.equal(xvdRes.format, 'XVD');
  assert.equal(xvdRes.isEncryptedOrSigned, true);
  assert.equal(xvdRes.compatibility.category, 'No compatible');
});

test('Analiza MicrosoftGame.config y genera informes INI, JSON, HTML y lanzador con confirmacion', async () => {
  const { xex2Buffer, configText } = buildSyntheticTestSamples();
  const cfgBytes = new TextEncoder().encode(configText).buffer;

  const r1 = await analyzeRawBuffer(xex2Buffer, 'default.xex', 'Juego/default.xex');
  const r2 = await analyzeRawBuffer(cfgBytes, 'MicrosoftGame.config', 'Juego/MicrosoftGame.config');

  assert.equal(r2.format, 'XML_CONFIG');
  assert.ok(r2.adaptedConfigText?.includes('Windows.Desktop'));

  const summary = summarizePackage([r1, r2]);
  const reports = generateAllReports([r1, r2], summary, DEFAULT_EMU_CFG);

  assert.match(reports.compatIni, /RecommendedEngine=Xenia/);
  assert.match(reports.reportJson, /Requiere emulación o un entorno compatible/);
  assert.match(reports.reportHtml, /Informe Técnico PuenteX/);
  assert.ok(reports.launchBat !== null);
  assert.match(reports.launchBat!, /Deseas autorizar iniciar el juego en Windows/);
  assert.match(reports.launchBat!, /if not exist "%GAME_FILE%"/);
  assert.match(reports.launchBat!, /if not exist "%EMU_EXE%"/);
  assert.equal(reports.win32ShimCpp, null);
});

test('Valida rutas seguras contra inyeccion y verifica adaptacion modular sin falsos positivos', async () => {
  assert.equal(sanitizeWindowsPath('C:\\Juegos\\default.xex').safe, true);
  assert.equal(sanitizeWindowsPath('C:\\Juegos\\juego.xex & calc.exe').safe, false);
  assert.equal(sanitizeWindowsPath('..\\..\\Windows\\System32\\cmd.exe').safe, false);

  const { peXboxBuffer } = buildSyntheticTestSamples();
  const peRes = await analyzeRawBuffer(peXboxBuffer, 'GameXbox.exe', 'Durango/GameXbox.exe');
  const summary = summarizePackage([peRes]);
  const plan = buildAdaptationPlan([peRes], summary);

  assert.equal(plan.isSourceProjectAdaptable, true);
  assert.ok(plan.validatedAdaptedFunctions.some((f) => f.includes('PuenteX_XInputGetState')));
  assert.ok(plan.validatedAdaptedFunctions.some((f) => f.includes('PuenteX_InitWasapiAudio')));
  assert.ok(plan.unimplementedFunctions.some((f) => f.includes('D3D12CreateDeviceX')));
  assert.ok(plan.cppRealImplementation && plan.cppRealImplementation.includes('E_NOTIMPL'));
});

test('Laboratorio Xbox Series X|S y Xbox One: deteccion independiente por evidencias y diagnostico GDK', async () => {
  const lab = buildXboxOneAndSeriesLabSamples();

  // Series X (Anaconda)
  const sxFiles = await Promise.all(
    lab.seriesX.map((f) => analyzeRawBuffer(f.buffer, f.name, f.path))
  );
  const sxDiag = analyzeXboxSeriesPackage(sxFiles, { isSyntheticSampleSet: true });
  assert.equal(sxDiag.detectedGeneration, 'Xbox Series X');
  assert.equal(sxDiag.isSyntheticSampleSet, true);
  assert.match(sxDiag.architecture, /x86_64/);
  assert.ok(sxDiag.formatsPresent.includes('PE32+'));
  assert.ok(sxDiag.formatsPresent.includes('XVD'));
  assert.ok(sxDiag.formatsPresent.includes('XML_CONFIG'));
  assert.ok(sxDiag.xboxExclusiveApis.includes('d3d12_xs.dll'));
  assert.ok(sxDiag.xboxExclusiveApis.includes('dstorage_xs.dll'));
  assert.ok(sxDiag.gdkComponentsDetected.includes('XGameRuntime.dll'));
  assert.ok(sxDiag.nonAutoTranslatableFunctions.some((fn) => fn.includes('D3D12CreateDeviceXS')));
  assert.equal(sxDiag.category, 'Adaptable mediante código fuente');
  assert.ok(
    sxDiag.technicalLimitations.some((l) => l.includes('NO convierte un paquete comercial'))
  );

  // Series S (Lockhart)
  const ssFiles = await Promise.all(
    lab.seriesS.map((f) => analyzeRawBuffer(f.buffer, f.name, f.path))
  );
  const ssDiag = analyzeXboxSeriesPackage(ssFiles, { isSyntheticSampleSet: true });
  assert.equal(ssDiag.detectedGeneration, 'Xbox Series S');
  assert.ok(ssDiag.xboxExclusiveApis.includes('xg_xs.dll'));

  // Xbox One (Durango)
  const xoFiles = await Promise.all(
    lab.xboxOne.map((f) => analyzeRawBuffer(f.buffer, f.name, f.path))
  );
  const xoDiag = analyzeXboxSeriesPackage(xoFiles, { isSyntheticSampleSet: true });
  assert.equal(xoDiag.detectedGeneration, 'Xbox One');
  assert.ok(xoDiag.xboxExclusiveApis.includes('d3d12_x.dll'));

  // XVD cifrado y truncado
  const xvdErrFiles = await Promise.all(
    lab.xvdDamagedAndEncrypted.map((f) => analyzeRawBuffer(f.buffer, f.name, f.path))
  );
  const xvdErrDiag = analyzeXboxSeriesPackage(xvdErrFiles, { isSyntheticSampleSet: true });
  assert.equal(xvdErrDiag.category, 'No compatible');
  assert.equal(xvdErrDiag.canPrepareGdkDesktopRoute, false);
});

