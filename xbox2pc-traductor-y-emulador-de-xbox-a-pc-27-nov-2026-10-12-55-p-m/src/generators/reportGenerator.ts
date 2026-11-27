import JSZip from 'jszip';
import { AdaptationPlan, buildAdaptationPlan } from '../adaptation/adaptationEngine';
import { analyzeXboxSeriesPackage } from '../analyzers/xboxSeriesAnalyzer';
import { AnalyzedFileResult, EmulatorConfig, PackageSummary } from '../types/puentex';

export interface GeneratedReports {
  compatIni: string;
  reportJson: string;
  reportHtml: string;
  launchBat: string | null;
  win32ShimCpp: string | null;
  adaptationPlan: AdaptationPlan;
  warnings: string[];
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function sanitizeWindowsPath(rawPath: string): { safe: boolean; value: string; reason?: string } {
  const trimmed = rawPath.trim();
  if (!trimmed) return { safe: false, value: '', reason: 'Ruta vacía.' };
  // Reject shell command-injection characters and directory traversal
  if (/[&|;><`^\r\n]/.test(trimmed) || trimmed.includes('..')) {
    return {
      safe: false,
      value: '',
      reason: `Ruta rechazada por seguridad (contiene caracteres de shell o '..'): ${trimmed}`
    };
  }
  return { safe: true, value: trimmed.replace(/\//g, '\\') };
}

export function generateAllReports(
  results: AnalyzedFileResult[],
  summary: PackageSummary,
  emulatorConfig: EmulatorConfig
): GeneratedReports {
  const entry = summary.entryFile;
  const recEmu = entry?.compatibility.recommendedEmulator ?? 'No disponible';
  const adaptationPlan = buildAdaptationPlan(results, summary);
  const seriesDiagnosis = analyzeXboxSeriesPackage(results);
  const warnings: string[] = [];

  // 1. PuenteX_Compat.ini (built strictly from real analysis)
  const compatIni = [
    `; PuenteX - Perfil de Compatibilidad generado a partir de analisis real`,
    `; Paquete: ${summary.packageName}`,
    `; Generacion detectada: ${summary.primaryGeneration}`,
    `; Clasificacion: ${summary.primaryCategory}`,
    ``,
    `[Analisis]`,
    `PackageName=${summary.packageName}`,
    `EntryFile=${entry ? entry.relativePath : 'Ninguno'}`,
    `Format=${entry ? entry.format : 'UNKNOWN'}`,
    `Architecture=${entry ? entry.architecture : 'Desconocida'}`,
    `Endianness=${entry ? entry.endianness : 'N/A'}`,
    `Classification=${summary.primaryCategory}`,
    ``,
    `[Emulador]`,
    `RecommendedEngine=${recEmu}`,
    `XeniaPath=${emulatorConfig.xeniaPath || 'NO_CONFIGURADO'}`,
    `XeniaBackend=${emulatorConfig.xeniaBackend}`,
    `CxbxPath=${emulatorConfig.cxbxPath || 'NO_CONFIGURADO'}`,
    `CxbxVideoBackend=${emulatorConfig.cxbxVideoBackend}`,
    ``,
    `[AdaptacionModular]`,
    `SourceProjectAdaptable=${adaptationPlan.isSourceProjectAdaptable ? 'true' : 'false'}`,
    `ValidatedAdaptedFunctions=${adaptationPlan.validatedAdaptedFunctions.length}`,
    `UnimplementedConsoleFunctions=${adaptationPlan.unimplementedFunctions.length}`,
    ``,
    `[DependenciasFaltantes]`,
    ...(summary.allMissingDependencies.length > 0
      ? summary.allMissingDependencies.map((d, idx) => `Missing_${idx + 1}=${d}`)
      : ['None=0']),
    ``,
    `[EntradaYAudioPC]`,
    `InputBridge=XInput_1_4`,
    `AudioTarget=WASAPI`
  ].join('\n');

  // 2. PuenteX_Report.json
  const reportObj = {
    herramienta: 'PuenteX',
    fechaAnalisis: new Date().toISOString(),
    resumen: {
      paquete: summary.packageName,
      generacionPrincipal: summary.primaryGeneration,
      categoriaCompatibilidad: summary.primaryCategory,
      archivoEntrada: entry?.relativePath ?? null,
      totalArchivos: summary.totalFiles,
      tamanoTotalBytes: summary.totalBytes,
      archivosConErrores: summary.malformedCount,
      dependenciasFaltantes: summary.allMissingDependencies,
      funcionesPorImplementar: summary.allFunctionsToImplement
    },
    adaptacionModular: {
      proyectoAdaptableConCodigoFuente: adaptationPlan.isSourceProjectAdaptable,
      funcionesValidadasAdaptadas: adaptationPlan.validatedAdaptedFunctions,
      funcionesSinImplementacion: adaptationPlan.unimplementedFunctions,
      subsistemas: adaptationPlan.subsystems
    },
    diagnosticoSeriesXS: seriesDiagnosis,
    archivos: results.map((r) => ({
      ruta: r.relativePath,
      tamanoBytes: r.size,
      formato: r.format,
      generacion: r.generation,
      arquitectura: r.architecture,
      endianness: r.endianness,
      firmaHex: r.magicHex,
      danadoOMalformado: r.isMalformed,
      datosComprobados: r.provenFacts,
      inferencias: r.inferences,
      importaciones: r.imports,
      exportaciones: r.exports,
      validaciones: r.validationIssues,
      compatibilidad: r.compatibility
    }))
  };
  const reportJson = JSON.stringify(reportObj, null, 2);

  // 3. PuenteX_Report.html
  const fileRowsHtml = results
    .map(
      (r) => `
      <tr>
        <td><code>${escapeHtml(r.relativePath)}</code></td>
        <td>${escapeHtml(r.format)}</td>
        <td>${escapeHtml(r.architecture)}</td>
        <td>${escapeHtml(r.compatibility.category)}</td>
        <td>${r.imports.length}</td>
        <td>${r.validationIssues.length}</td>
      </tr>`
    )
    .join('');

  const subsystemRowsHtml = adaptationPlan.subsystems
    .map(
      (s) => `
      <tr>
        <td><strong>${escapeHtml(s.subsystem)}</strong></td>
        <td>${escapeHtml(s.status)}</td>
        <td>${escapeHtml(s.technicalDetail)}</td>
      </tr>`
    )
    .join('');

  const reportHtml = `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <title>Informe PuenteX — ${escapeHtml(summary.packageName)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b0f14; color: #e2e8f0; margin: 0; padding: 32px; }
    h1, h2 { color: #ffffff; }
    .meta { color: #94a3b8; font-size: 14px; margin-bottom: 24px; }
    .card { background: #121820; border: 1px solid #232d3b; border-radius: 8px; padding: 20px; margin-bottom: 24px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #232d3b; }
    th { color: #94a3b8; font-weight: 600; }
    code { font-family: ui-monospace, monospace; color: #86efac; }
  </style>
</head>
<body>
  <h1>Informe Técnico PuenteX: ${escapeHtml(summary.packageName)}</h1>
  <p class="meta">Generación: ${escapeHtml(summary.primaryGeneration)} · Clasificación: ${escapeHtml(summary.primaryCategory)} · Archivos: ${summary.totalFiles}</p>
  <div class="card">
    <h2>Resumen de viabilidad</h2>
    <p>${escapeHtml(entry?.compatibility.viabilityExplanation || 'Sin ejecutable principal detectado.')}</p>
    <p><strong>Dependencias faltantes / consola:</strong> ${escapeHtml(summary.allMissingDependencies.join(', ') || 'Ninguna detectada')}</p>
  </div>
  <div class="card">
    <h2>Evaluación de adaptación modular</h2>
    <table>
      <thead><tr><th>Subsistema</th><th>Estado</th><th>Detalle</th></tr></thead>
      <tbody>${subsystemRowsHtml}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Detalle por archivo</h2>
    <table>
      <thead>
        <tr>
          <th>Archivo</th>
          <th>Formato</th>
          <th>Arquitectura</th>
          <th>Compatibilidad</th>
          <th>Importaciones</th>
          <th>Alertas</th>
        </tr>
      </thead>
      <tbody>${fileRowsHtml}</tbody>
    </table>
  </div>
</body>
</html>`;

  // 4. Lanzar_en_PC.bat (ONLY if technically viable, validating emulator path, game path, safe arguments, and asking authorization)
  let launchBat: string | null = null;
  if (entry && entry.compatibility.canGenerateLaunchScript && !entry.isMalformed) {
    const safeTarget = sanitizeWindowsPath(entry.relativePath);
    if (!safeTarget.safe) {
      warnings.push(safeTarget.reason || 'Ruta del juego bloqueada por seguridad.');
    } else if (recEmu === 'Xenia') {
      const rawEmu = emulatorConfig.xeniaPath || 'xenia_canary.exe';
      const safeEmu = sanitizeWindowsPath(rawEmu);
      if (!safeEmu.safe) {
        warnings.push(safeEmu.reason || 'Ruta de Xenia bloqueada por seguridad.');
      } else {
        const backendFlag = emulatorConfig.xeniaBackend === 'd3d12' ? 'd3d12' : 'vulkan';
        launchBat = `@echo off
setlocal
title PuenteX - Lanzador Xenia (${summary.packageName})
echo ====================================================================
echo   PuenteX - Ejecutar juego de Xbox 360 en Windows PC
echo ====================================================================
set "GAME_FILE=${safeTarget.value}"
set "EMU_EXE=${safeEmu.value}"

if not exist "%GAME_FILE%" (
  echo [ERROR] No se encontro el archivo del juego: "%GAME_FILE%"
  echo Coloca este script en la carpeta padre del paquete o verifica la ruta.
  pause
  exit /b 1
)

if not exist "%EMU_EXE%" if exist "runtime\\xenia_canary.exe" set "EMU_EXE=runtime\\xenia_canary.exe"
if not exist "%EMU_EXE%" if exist "xenia_canary.exe" set "EMU_EXE=xenia_canary.exe"
if not exist "%EMU_EXE%" if exist "xenia.exe" set "EMU_EXE=xenia.exe"

if not exist "%EMU_EXE%" (
  echo [FALTA EMULADOR] No se encontro Xenia en "%EMU_EXE%".
  set /p DL="Deseas abrir la pagina oficial de descarga de Xenia Canary? (S/N): "
  if /I "%DL%"=="S" start "" "https://github.com/xenia-canary/xenia-canary/releases"
  pause
  exit /b 1
)

echo Juego verificado: "%GAME_FILE%"
echo Emulador verificado: "%EMU_EXE%" (--gpu=${backendFlag})
echo.
set /p CONFIRM="Deseas autorizar iniciar el juego en Windows usando %EMU_EXE%? (S/N): "
if /I not "%CONFIRM%"=="S" (
  echo Operacion cancelada por el usuario.
  exit /b 0
)
start "" "%EMU_EXE%" --gpu=${backendFlag} "%GAME_FILE%"
`;
      }
    } else if (recEmu === 'Cxbx-Reloaded') {
      const rawEmu = emulatorConfig.cxbxPath || 'cxbx.exe';
      const safeEmu = sanitizeWindowsPath(rawEmu);
      if (!safeEmu.safe) {
        warnings.push(safeEmu.reason || 'Ruta de Cxbx-Reloaded bloqueada por seguridad.');
      } else {
        launchBat = `@echo off
setlocal
title PuenteX - Lanzador Cxbx-Reloaded (${summary.packageName})
echo ====================================================================
echo   PuenteX - Ejecutar juego de Xbox Original en Windows PC
echo ====================================================================
set "GAME_FILE=${safeTarget.value}"
set "EMU_EXE=${safeEmu.value}"

if not exist "%GAME_FILE%" (
  echo [ERROR] No se encontro el archivo del juego: "%GAME_FILE%"
  pause
  exit /b 1
)

if not exist "%EMU_EXE%" if exist "runtime\\cxbx.exe" set "EMU_EXE=runtime\\cxbx.exe"
if not exist "%EMU_EXE%" if exist "cxbx.exe" set "EMU_EXE=cxbx.exe"

if not exist "%EMU_EXE%" (
  echo [FALTA EMULADOR] No se encontro Cxbx-Reloaded en "%EMU_EXE%".
  set /p DL="Deseas abrir la pagina oficial de descarga de Cxbx-Reloaded? (S/N): "
  if /I "%DL%"=="S" start "" "https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/releases"
  pause
  exit /b 1
)

echo Juego verificado: "%GAME_FILE%"
echo Emulador verificado: "%EMU_EXE%" (/load)
echo.
set /p CONFIRM="Deseas autorizar iniciar el juego en Windows usando %EMU_EXE%? (S/N): "
if /I not "%CONFIRM%"=="S" (
  echo Operacion cancelada por el usuario.
  exit /b 0
)
start "" "%EMU_EXE%" /load "%GAME_FILE%"
`;
      }
    } else if (summary.primaryCategory === 'Compatible con Windows nativo') {
      launchBat = `@echo off
setlocal
title PuenteX - Lanzador nativo Windows (${summary.packageName})
set "GAME_FILE=${safeTarget.value}"
if not exist "%GAME_FILE%" (
  echo [ERROR] No se encontro el ejecutable: "%GAME_FILE%"
  pause
  exit /b 1
)
set /p CONFIRM="Confirmas iniciar "%GAME_FILE%" en Windows? (S/N): "
if /I not "%CONFIRM%"=="S" exit /b 0
start "" "%GAME_FILE%"
`;
    }
  }

  return {
    compatIni,
    reportJson,
    reportHtml,
    launchBat,
    win32ShimCpp: adaptationPlan.cppRealImplementation,
    adaptationPlan,
    warnings
  };
}

export async function buildExportZip(
  results: AnalyzedFileResult[],
  reports: GeneratedReports
): Promise<Blob> {
  const zip = new JSZip();
  zip.file('PuenteX_Compat.ini', reports.compatIni);
  zip.file('PuenteX_Report.json', reports.reportJson);
  zip.file('PuenteX_Report.html', reports.reportHtml);

  if (reports.launchBat) {
    zip.file('Lanzar_en_PC.bat', reports.launchBat);
  }
  if (reports.win32ShimCpp) {
    zip.file('adaptacion/PuenteX_Win32_Shim.cpp', reports.win32ShimCpp);
  }

  for (const r of results) {
    if (r.adaptedConfigText) {
      const targetName =
        r.name.toLowerCase() === 'microsoftgame.config'
          ? 'MicrosoftGame.PC.config'
          : `adaptado_${r.name}`;
      zip.file(targetName, r.adaptedConfigText);
    }
  }

  return await zip.generateAsync({ type: 'blob' });
}

export function triggerFileDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
