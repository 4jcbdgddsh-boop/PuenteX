import React, { useState } from 'react';
import { CheckCircle2, Play, XCircle } from 'lucide-react';
import {
  analyzeRawBuffer,
  analyzeXboxSeriesPackage,
  buildSyntheticTestSamples,
  buildXboxOneAndSeriesLabSamples,
  summarizePackage
} from '../analyzers';
import { generateAllReports } from '../generators/reportGenerator';
import { EmulatorConfig } from '../types/puentex';

interface TestCaseOutcome {
  name: string;
  passed: boolean;
  detail: string;
}

const TEST_EMU_CFG: EmulatorConfig = {
  xeniaPath: 'C:\\Emuladores\\Xenia\\xenia_canary.exe',
  xeniaBackend: 'vulkan',
  cxbxPath: 'C:\\Emuladores\\Cxbx\\cxbx.exe',
  cxbxVideoBackend: 'd3d9',
  requireConfirmationBeforeLaunch: true
};

export const TestsAndQualityView: React.FC = () => {
  const [outcomes, setOutcomes] = useState<TestCaseOutcome[]>([]);
  const [isRunning, setIsRunning] = useState(false);

  const runLiveTests = async () => {
    setIsRunning(true);
    const results: TestCaseOutcome[] = [];
    const samples = buildSyntheticTestSamples();
    const lab = buildXboxOneAndSeriesLabSamples();

    try {
      // 1. XEX2
      const beforeXex = new Uint8Array(samples.xex2Buffer.slice(0));
      const xex = await analyzeRawBuffer(samples.xex2Buffer, 'default.xex', 'Test/default.xex');
      const unchanged = beforeXex.every((b, idx) => b === new Uint8Array(samples.xex2Buffer)[idx]);
      results.push({
        name: 'Cabecera XEX2 + PowerPC Big-Endian + Inmutabilidad',
        passed:
          xex.format === 'XEX2' &&
          xex.endianness === 'Big-Endian' &&
          xex.compatibility.category === 'Requiere emulación o un entorno compatible' &&
          xex.compatibility.recommendedEmulator === 'Xenia' &&
          unchanged,
        detail: `Formato=${xex.format}, Generación=${xex.generation}, Emulador=${xex.compatibility.recommendedEmulator}, Buffer intacto=${unchanged}`
      });

      // 2. XBEH
      const xbe = await analyzeRawBuffer(samples.xbeBuffer, 'default.xbe', 'Test/default.xbe');
      results.push({
        name: 'Cabecera XBEH (Xbox Original) + Título UTF-16LE + Secciones',
        passed:
          xbe.format === 'XBE' &&
          xbe.generation === 'Xbox Original' &&
          xbe.endianness === 'Little-Endian' &&
          xbe.compatibility.recommendedEmulator === 'Cxbx-Reloaded' &&
          xbe.sections.some((s) => s.name === '.text'),
        detail: `Formato=${xbe.format}, Generación=${xbe.generation}, Secciones=${xbe.sections.length}`
      });

      // 3. Xbox Series X synthetic lab sample
      const sxAnalyzed = await Promise.all(
        lab.seriesX.map((item) => analyzeRawBuffer(item.buffer, item.name, item.path))
      );
      const sxDiag = analyzeXboxSeriesPackage(sxAnalyzed, { isSyntheticSampleSet: true });
      results.push({
        name: 'Xbox Series X (Anaconda) + d3d12_xs.dll + XVD v3 + MicrosoftGame.config',
        passed:
          sxDiag.detectedGeneration === 'Xbox Series X' &&
          sxDiag.xboxExclusiveApis.includes('d3d12_xs.dll') &&
          sxDiag.xboxExclusiveApis.includes('dstorage_xs.dll') &&
          sxDiag.category === 'Adaptable mediante código fuente' &&
          sxDiag.isSyntheticSampleSet,
        detail: `Generación=${sxDiag.detectedGeneration}, APIs=${sxDiag.xboxExclusiveApis.join(', ')}, Clasificación=${sxDiag.category}`
      });

      // 4. Xbox Series S & Xbox One independent differentiation
      const ssAnalyzed = await Promise.all(
        lab.seriesS.map((item) => analyzeRawBuffer(item.buffer, item.name, item.path))
      );
      const ssDiag = analyzeXboxSeriesPackage(ssAnalyzed, { isSyntheticSampleSet: true });
      const xoAnalyzed = await Promise.all(
        lab.xboxOne.map((item) => analyzeRawBuffer(item.buffer, item.name, item.path))
      );
      const xoDiag = analyzeXboxSeriesPackage(xoAnalyzed, { isSyntheticSampleSet: true });
      results.push({
        name: 'Diferenciación independiente: Xbox Series S (Lockhart) vs Xbox One (Durango)',
        passed:
          ssDiag.detectedGeneration === 'Xbox Series S' &&
          xoDiag.detectedGeneration === 'Xbox One' &&
          ssDiag.xboxExclusiveApis.includes('xg_xs.dll') &&
          xoDiag.xboxExclusiveApis.includes('d3d12_x.dll'),
        detail: `Series S=${ssDiag.detectedGeneration}, Xbox One=${xoDiag.detectedGeneration}`
      });

      // 5. XVD encrypted / truncated & malformed binary
      const xvdErrAnalyzed = await Promise.all(
        lab.xvdDamagedAndEncrypted.map((item) => analyzeRawBuffer(item.buffer, item.name, item.path))
      );
      const mal = await analyzeRawBuffer(samples.malformedBuffer, 'roto.exe', 'Test/roto.exe');
      results.push({
        name: 'Detección segura de XVD cifrado, XVD truncado y PE malformado',
        passed:
          xvdErrAnalyzed[0].isEncryptedOrSigned &&
          xvdErrAnalyzed[0].compatibility.category === 'No compatible' &&
          xvdErrAnalyzed[1].isMalformed &&
          mal.isMalformed &&
          mal.compatibility.category === 'No compatible' &&
          !mal.compatibility.canGenerateLaunchScript,
        detail: `XVD cifrado=${xvdErrAnalyzed[0].compatibility.category}, XVD truncado=${xvdErrAnalyzed[1].isMalformed}, PE roto=${mal.isMalformed}`
      });

      // 6. Reports
      const cfgBuf = new TextEncoder().encode(samples.configText).buffer;
      const cfg = await analyzeRawBuffer(cfgBuf, 'MicrosoftGame.config', 'Test/MicrosoftGame.config');
      const summary = summarizePackage([xex, cfg]);
      const reports = generateAllReports([xex, cfg], summary, TEST_EMU_CFG);
      results.push({
        name: 'Generación real de INI, JSON, HTML y Lanzador con confirmación',
        passed:
          reports.compatIni.includes('RecommendedEngine=Xenia') &&
          reports.reportJson.includes('Requiere emulación o un entorno compatible') &&
          reports.launchBat !== null &&
          reports.launchBat.includes('CONFIRM') &&
          reports.win32ShimCpp === null,
        detail: 'INI/JSON/HTML generados; Lanzador exige confirmación; sin shim falso para PowerPC'
      });
    } catch (err) {
      results.push({
        name: 'Error inesperado en pruebas',
        passed: false,
        detail: String(err)
      });
    }

    setOutcomes(results);
    setIsRunning(false);
  };

  return (
    <section className="mx-auto max-w-5xl px-6 py-8">
      <div className="mb-8 flex flex-col gap-4 border-b border-slate-800 pb-6 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Pruebas automatizadas y control de calidad
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Ejecuta verificaciones reales sobre los analizadores binarios (XEX2, XBE, PE32+, XVD, XML y muestras dañadas) y comprueba que los archivos originales permanecen intactos.
          </p>
        </div>

        <button
          type="button"
          disabled={isRunning}
          onClick={runLiveTests}
          className="inline-flex items-center gap-2 rounded-lg bg-[#107C10] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#149414] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Play className="h-4 w-4" />
          <span>{isRunning ? 'Ejecutando...' : 'Ejecutar batería de pruebas'}</span>
        </button>
      </div>

      {outcomes.length > 0 ? (
        <div className="space-y-3">
          {outcomes.map((item, idx) => (
            <div
              key={idx}
              className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#121820] p-4"
            >
              {item.passed ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              )}
              <div className="min-w-0">
                <div className="text-sm font-medium text-slate-100">{item.name}</div>
                <div className="mt-1 font-mono text-xs text-slate-400">{item.detail}</div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-[#121820] p-8 text-center text-sm text-slate-400">
          Pulsa <strong className="text-slate-200">Ejecutar batería de pruebas</strong> para validar los analizadores binarios aquí, o ejecuta <span className="font-mono text-slate-200">npx tsx --test tests/analyzers.test.ts</span> en terminal.
        </div>
      )}
    </section>
  );
};
