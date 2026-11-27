import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode,
  FolderPlus,
  Play,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Trash2,
  X
} from 'lucide-react';
import { buildAdaptationPlan } from '../adaptation/adaptationEngine';
import { formatBytes } from '../analyzers/binaryReader';
import { buildExportZip, GeneratedReports, triggerFileDownload } from '../generators/reportGenerator';
import {
  AnalyzedFileResult,
  CompatibilityCategory,
  EmulatorConfig,
  OperationLogEntry,
  PackageSummary
} from '../types/puentex';

interface AnalysisWorkbenchProps {
  files: AnalyzedFileResult[];
  summary: PackageSummary;
  reports: GeneratedReports | null;
  emulatorConfig: EmulatorConfig;
  logs: OperationLogEntry[];
  scanProgress: { current: number; total: number } | null;
  onGenerateReports: () => void;
  onClearGeneratedReports: () => void;
  onAddLog: (level: OperationLogEntry['level'], operation: string, detail: string) => void;
  onReset: () => void;
  onPickNewFiles: () => void;
  onGoToEmulators: () => void;
}

type InspectorTab = 'diagnostico' | 'adaptacion' | 'hechos' | 'dependencias' | 'hex' | 'informes';

function getCategoryColor(cat: CompatibilityCategory): string {
  switch (cat) {
    case 'Compatible con Windows nativo':
      return 'text-emerald-400';
    case 'Compatible parcialmente':
      return 'text-sky-400';
    case 'Requiere emulación o un entorno compatible':
      return 'text-amber-300';
    case 'Adaptable mediante código fuente':
      return 'text-orange-400';
    case 'No compatible':
      return 'text-red-400';
    case 'Información insuficiente':
    default:
      return 'text-slate-400';
  }
}

export const AnalysisWorkbench: React.FC<AnalysisWorkbenchProps> = ({
  files,
  summary,
  reports,
  emulatorConfig,
  logs,
  scanProgress,
  onGenerateReports,
  onClearGeneratedReports,
  onAddLog,
  onReset,
  onPickNewFiles,
  onGoToEmulators
}) => {
  const [selectedId, setSelectedId] = useState<string>(summary.entryFile?.id ?? files[0]?.id ?? '');
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('diagnostico');
  const [filterQuery, setFilterQuery] = useState('');
  const [isZipping, setIsZipping] = useState(false);
  const [showEmuModal, setShowEmuModal] = useState(false);
  const [showLogs, setShowLogs] = useState(true);

  const selectedFile = useMemo(
    () => files.find((f) => f.id === selectedId) ?? files[0] ?? null,
    [files, selectedId]
  );

  const adaptationPlan = useMemo(
    () => reports?.adaptationPlan ?? buildAdaptationPlan(files, summary),
    [reports, files, summary]
  );

  const filteredFiles = useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    if (!q) return files;
    return files.filter(
      (f) =>
        f.relativePath.toLowerCase().includes(q) ||
        f.format.toLowerCase().includes(q) ||
        f.compatibility.category.toLowerCase().includes(q)
    );
  }, [files, filterQuery]);

  const handleDownloadAllZip = async () => {
    if (!reports) return;
    setIsZipping(true);
    try {
      const blob = await buildExportZip(files, reports);
      const safeName = summary.packageName.replace(/[^a-zA-Z0-9_-]/g, '_') || 'PuenteX_Paquete';
      triggerFileDownload(blob, `${safeName}_Informe_PC.zip`);
      onAddLog('ok', 'Paquete exportado', `Generado ${safeName}_Informe_PC.zip sin alterar archivos originales.`);
    } finally {
      setIsZipping(false);
    }
  };

  const handleAuthorizedEmulatorExport = () => {
    if (!reports) {
      onGenerateReports();
    }
    if (reports?.launchBat) {
      triggerFileDownload(
        new Blob([reports.launchBat], { type: 'application/x-msdos-program' }),
        'Lanzar_en_PC.bat'
      );
      onAddLog(
        'ok',
        'Lanzador autorizado',
        `Script Lanzar_en_PC.bat descargado para ${summary.entryFile?.compatibility.recommendedEmulator}.`
      );
      setShowEmuModal(false);
    }
  };

  const recommendedEmu = summary.entryFile?.compatibility.recommendedEmulator ?? 'No disponible';
  const configuredPath =
    recommendedEmu === 'Xenia'
      ? emulatorConfig.xeniaPath || 'xenia_canary.exe (pendiente de configurar)'
      : recommendedEmu === 'Cxbx-Reloaded'
      ? emulatorConfig.cxbxPath || 'cxbx.exe (pendiente de configurar)'
      : 'No aplica';

  return (
    <section className="mx-auto max-w-7xl px-6 py-8">
      {/* Real scan progress bar if active */}
      {scanProgress && (
        <div className="mb-5 rounded-xl border border-emerald-500/30 bg-[#121820] px-5 py-3.5 text-xs">
          <div className="flex items-center justify-between text-slate-200">
            <span>Analizando cabeceras binarias en modo solo lectura...</span>
            <span className="font-mono tabular-nums">
              {scanProgress.current} / {scanProgress.total}
            </span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full bg-emerald-500 transition-all duration-150"
              style={{
                width: `${scanProgress.total > 0 ? Math.round((scanProgress.current / scanProgress.total) * 100) : 0}%`
              }}
            />
          </div>
        </div>
      )}

      {/* Header & Main Actions */}
      <div className="flex flex-col gap-5 border-b border-slate-800 pb-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-400">
            <span>Análisis en modo solo lectura</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{summary.totalFiles} archivos</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{formatBytes(summary.totalBytes)}</span>
            {summary.malformedCount > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-red-400 tabular-nums">{summary.malformedCount} con errores</span>
              </>
            )}
          </div>
          <h1 className="mt-1.5 text-2xl font-semibold tracking-tight text-slate-100">
            {summary.packageName}
          </h1>
          <p className={`mt-1 text-sm font-medium ${getCategoryColor(summary.primaryCategory)}`}>
            {summary.primaryCategory} · {summary.primaryGeneration}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={onPickNewFiles}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#1A222D] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FolderPlus className="h-3.5 w-3.5" />
            <span>Cambiar archivos</span>
          </button>

          <button
            type="button"
            onClick={onReset}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 px-3.5 py-2 text-xs font-medium text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Limpiar</span>
          </button>

          <button
            type="button"
            onClick={() => {
              onGenerateReports();
              setInspectorTab('informes');
            }}
            className="inline-flex items-center gap-2 rounded-lg bg-[#107C10] px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-[#149414] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Preparar paquete e informes</span>
          </button>

          <button
            type="button"
            onClick={() => {
              if (!reports) onGenerateReports();
              setShowEmuModal(true);
            }}
            className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/20 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" />
            <span>Iniciar / Lanzar juego</span>
          </button>
        </div>
      </div>

      {/* Honest Windows Playability & Adaptation Strip */}
      <div className="mt-5 flex flex-col gap-4 rounded-xl border border-slate-800 bg-[#121820] px-5 py-4 md:flex-row md:items-center md:justify-between">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-slate-200">
            Resultado técnico de ejecución en Windows
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-400">
            {summary.entryFile?.compatibility.viabilityExplanation ||
              'Selecciona un ejecutable válido para evaluar su adaptación o emulación en Windows.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {reports ? (
            <>
              <button
                type="button"
                disabled={isZipping}
                onClick={handleDownloadAllZip}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#107C10] px-4 py-2 text-xs font-medium text-white hover:bg-[#149414] whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                <span>{isZipping ? 'Empaquetando...' : 'Descargar paquete PC (.zip)'}</span>
              </button>
              <button
                type="button"
                onClick={onClearGeneratedReports}
                title="Eliminar paquete generado sin afectar los archivos originales"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs font-medium text-slate-300 hover:text-red-300 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Eliminar generados</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => {
                onGenerateReports();
                setInspectorTab('adaptacion');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Evaluar adaptación a Windows</span>
            </button>
          )}
        </div>
      </div>

      {/* Main Split Workspace */}
      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: File Explorer */}
        <div className="lg:col-span-5">
          <div className="mb-3 flex items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-200">
              Explorador de archivos ({filteredFiles.length})
            </h2>
            <input
              type="text"
              value={filterQuery}
              onChange={(e) => setFilterQuery(e.target.value)}
              placeholder="Filtrar por nombre o formato..."
              className="w-48 rounded-lg border border-slate-800 bg-[#121820] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#121820]">
            <div className="max-h-[560px] overflow-y-auto divide-y divide-slate-800/70">
              {filteredFiles.map((file) => {
                const isSelected = selectedFile?.id === file.id;
                return (
                  <button
                    key={file.id}
                    type="button"
                    onClick={() => setSelectedId(file.id)}
                    className={`w-full px-4 py-3 text-left transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#1A2430]' : 'hover:bg-[#171F29]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-2">
                        <FileCode className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        <span className="truncate font-mono text-xs font-medium text-slate-100">
                          {file.relativePath}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                        {formatBytes(file.size)}
                      </span>
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px]">
                      <span className="font-mono text-slate-300">{file.format}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-400">{file.architecture}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className={getCategoryColor(file.compatibility.category)}>
                        {file.compatibility.category}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right: Detailed Binary & Compatibility Panel */}
        <div className="lg:col-span-7">
          {selectedFile ? (
            <div className="rounded-xl border border-slate-800 bg-[#121820] p-5">
              <div className="border-b border-slate-800 pb-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="font-mono text-sm font-semibold text-white">
                    {selectedFile.relativePath}
                  </h2>
                  <span className="font-mono text-xs text-slate-400">
                    Firma: {selectedFile.magicHex}
                  </span>
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  <span>{selectedFile.generation}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedFile.architecture}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedFile.endianness}</span>
                  {selectedFile.isEncryptedOrSigned && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="text-amber-300">Firmado / Cifrado</span>
                    </>
                  )}
                </div>
              </div>

              {/* Inspector Tabs */}
              <div className="mt-4 flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#0B0F14] p-1">
                {(
                  [
                    { id: 'diagnostico', label: 'Compatibilidad' },
                    { id: 'adaptacion', label: 'Adaptación PC' },
                    { id: 'hechos', label: 'Comprobado vs Inferido' },
                    { id: 'dependencias', label: `Dependencias (${selectedFile.imports.length})` },
                    { id: 'hex', label: 'Hex y Cadenas' },
                    { id: 'informes', label: 'Informes' }
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setInspectorTab(tab.id)}
                    className={`rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      inspectorTab === tab.id ? 'bg-[#1A222D] text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="mt-5 space-y-5 text-xs">
                {inspectorTab === 'diagnostico' && (
                  <>
                    {selectedFile.validationIssues.length > 0 && (
                      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3.5 text-red-200">
                        <div className="flex items-center gap-2 font-semibold">
                          <ShieldAlert className="h-4 w-4 text-red-400" />
                          <span>Alertas de validación estructural</span>
                        </div>
                        <ul className="mt-2 space-y-1">
                          {selectedFile.validationIssues.map((issue, idx) => (
                            <li key={idx}>
                              <span className="font-mono text-red-300">[{issue.code}]</span> {issue.message}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div>
                      <div className="text-slate-400">Clasificación técnica</div>
                      <div className={`mt-1 text-base font-semibold ${getCategoryColor(selectedFile.compatibility.category)}`}>
                        {selectedFile.compatibility.category}
                      </div>
                      <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                        {selectedFile.compatibility.summary}
                      </p>
                    </div>

                    <div className="border-t border-slate-800 pt-4">
                      <div className="font-medium text-slate-200">Razones técnicas comprobadas</div>
                      <ul className="mt-2 list-disc space-y-1.5 pl-4 text-slate-300">
                        {selectedFile.compatibility.technicalReasons.map((reason, i) => (
                          <li key={i}>{reason}</li>
                        ))}
                      </ul>
                    </div>

                    <div className="border-t border-slate-800 pt-4">
                      <div className="font-medium text-slate-200">Viabilidad y siguiente paso real</div>
                      <p className="mt-1.5 leading-relaxed text-slate-300">
                        {selectedFile.compatibility.viabilityExplanation}
                      </p>
                      <div className="mt-2 text-slate-400">
                        Motor recomendado:{' '}
                        <span className="font-mono text-slate-200">
                          {selectedFile.compatibility.recommendedEmulator}
                        </span>
                      </div>
                    </div>

                    {selectedFile.compatibility.missingDependencies.length > 0 && (
                      <div className="border-t border-slate-800 pt-4">
                        <div className="font-medium text-amber-300">
                          Dependencias faltantes o exclusivas de consola
                        </div>
                        <div className="mt-2 font-mono text-slate-200 leading-relaxed">
                          {selectedFile.compatibility.missingDependencies.join(' · ')}
                        </div>
                      </div>
                    )}
                  </>
                )}

                {inspectorTab === 'adaptacion' && (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                      <div>
                        <div className="font-semibold text-slate-100">Evaluación modular de adaptación a Windows</div>
                        <div className="mt-0.5 text-slate-400">
                          Funciones validadas con implementación real: {adaptationPlan.validatedAdaptedFunctions.length} · Pendientes de implementación: {adaptationPlan.unimplementedFunctions.length}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-2.5">
                      {adaptationPlan.subsystems.map((sub) => (
                        <div key={sub.subsystem} className="rounded-lg border border-slate-800 bg-[#0B0F14] p-3.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-slate-100">{sub.subsystem}</span>
                            <span
                              className={
                                sub.status === 'adaptado_real'
                                  ? 'text-emerald-400'
                                  : sub.status === 'requiere_codigo_fuente'
                                  ? 'text-orange-400'
                                  : sub.status === 'requiere_emulador'
                                  ? 'text-amber-300'
                                  : 'text-slate-400'
                              }
                            >
                              {sub.status === 'adaptado_real'
                                ? 'Adaptación real disponible'
                                : sub.status === 'requiere_codigo_fuente'
                                ? 'Requiere código fuente'
                                : sub.status === 'requiere_emulador'
                                ? 'Requiere emulación'
                                : 'No aplicable'}
                            </span>
                          </div>
                          <p className="mt-1 text-slate-300">{sub.technicalDetail}</p>
                          {sub.implementedFunctions.length > 0 && (
                            <div className="mt-2 font-mono text-[11px] text-emerald-400">
                              Implementado: {sub.implementedFunctions.join(', ')}
                            </div>
                          )}
                          {sub.pendingFunctions.length > 0 && (
                            <div className="mt-1 font-mono text-[11px] text-amber-300">
                              Pendiente / Faltante: {sub.pendingFunctions.join(', ')}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {inspectorTab === 'hechos' && (
                  <div className="space-y-5">
                    <div>
                      <h3 className="flex items-center gap-1.5 font-semibold text-emerald-400">
                        <CheckCircle2 className="h-4 w-4" />
                        <span>Datos comprobados directamente en el binario ({selectedFile.provenFacts.length})</span>
                      </h3>
                      <div className="mt-2.5 divide-y divide-slate-800/80 rounded-lg border border-slate-800 bg-[#0B0F14]">
                        {selectedFile.provenFacts.length > 0 ? (
                          selectedFile.provenFacts.map((fact, idx) => (
                            <div key={idx} className="flex items-center justify-between gap-4 px-3.5 py-2.5">
                              <div>
                                <div className="text-slate-300">{fact.label}</div>
                                {fact.offsetHex && (
                                  <div className="font-mono text-[10px] text-slate-500">Offset {fact.offsetHex}</div>
                                )}
                              </div>
                              <div className="font-mono text-right text-slate-100">{fact.value}</div>
                            </div>
                          ))
                        ) : (
                          <div className="px-3.5 py-4 text-slate-500">Sin campos binarios catalogados.</div>
                        )}
                      </div>
                    </div>

                    <div>
                      <h3 className="flex items-center gap-1.5 font-semibold text-amber-300">
                        <AlertTriangle className="h-4 w-4" />
                        <span>Inferencias técnicas derivadas ({selectedFile.inferences.length})</span>
                      </h3>
                      <div className="mt-2.5 space-y-2.5">
                        {selectedFile.inferences.length > 0 ? (
                          selectedFile.inferences.map((inf, idx) => (
                            <div key={idx} className="rounded-lg border border-slate-800 bg-[#0B0F14] p-3">
                              <div className="text-slate-200">{inf.claim}</div>
                              <div className="mt-1 text-[11px] text-slate-400">
                                Base: {inf.basis} · Confianza: {inf.confidence}
                              </div>
                            </div>
                          ))
                        ) : (
                          <p className="text-slate-500">No se generaron inferencias adicionales.</p>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {inspectorTab === 'dependencias' && (
                  <div className="space-y-5">
                    <div>
                      <h3 className="font-semibold text-slate-200">
                        Tablas de importación y bibliotecas ({selectedFile.imports.length})
                      </h3>
                      {selectedFile.imports.length > 0 ? (
                        <div className="mt-2.5 space-y-2.5">
                          {selectedFile.imports.map((imp, idx) => (
                            <div key={idx} className="rounded-lg border border-slate-800 bg-[#0B0F14] p-3">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono font-semibold text-slate-100">{imp.library}</span>
                                <span
                                  className={
                                    imp.classification === 'win32_standard'
                                      ? 'text-emerald-400'
                                      : imp.classification === 'directx_console' ||
                                        imp.classification === 'xbox_console_only'
                                      ? 'text-amber-300'
                                      : 'text-slate-400'
                                  }
                                >
                                  {imp.classification === 'win32_standard'
                                    ? 'Win32 estándar'
                                    : imp.classification === 'gdk_shared'
                                    ? 'GDK compartido (Xbox / PC)'
                                    : imp.classification === 'directx_console'
                                    ? 'DirectX exclusivo de consola'
                                    : imp.classification === 'xbox_console_only'
                                    ? 'API exclusiva de Xbox'
                                    : 'Tercero / Desconocida'}
                                </span>
                              </div>
                              <div className="mt-1.5 font-mono text-[11px] text-slate-400">
                                {imp.functions.join(', ')}
                              </div>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p className="mt-2 text-slate-500">
                          No se detectaron tablas de importación en los bytes analizados.
                        </p>
                      )}
                    </div>

                    {selectedFile.exports.length > 0 && (
                      <div>
                        <h3 className="font-semibold text-slate-200">
                          Tabla de exportación ({selectedFile.exports.length})
                        </h3>
                        <div className="mt-2 rounded-lg border border-slate-800 bg-[#0B0F14] p-3 font-mono text-[11px] text-slate-300">
                          {selectedFile.exports.join(', ')}
                        </div>
                      </div>
                    )}

                    {selectedFile.sections.length > 0 && (
                      <div>
                        <h3 className="font-semibold text-slate-200">
                          Secciones del binario ({selectedFile.sections.length})
                        </h3>
                        <div className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-[#0B0F14]">
                          <table className="w-full text-left font-mono text-[11px]">
                            <thead className="border-b border-slate-800 text-slate-400">
                              <tr>
                                <th className="px-3 py-2">Nombre</th>
                                <th className="px-3 py-2">VirtAddr</th>
                                <th className="px-3 py-2">RawOffset</th>
                                <th className="px-3 py-2 text-right">RawSize</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/70 text-slate-300">
                              {selectedFile.sections.map((sec, i) => (
                                <tr key={i}>
                                  <td className="px-3 py-1.5">{sec.name}</td>
                                  <td className="px-3 py-1.5">{sec.virtualAddress}</td>
                                  <td className="px-3 py-1.5">{sec.rawOffset}</td>
                                  <td className="px-3 py-1.5 text-right tabular-nums">{sec.rawSize} B</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {inspectorTab === 'hex' && (
                  <div className="space-y-4">
                    <div>
                      <div className="mb-1.5 text-slate-400">Primeros {Math.min(selectedFile.size, 192)} bytes</div>
                      <pre className="max-h-60 overflow-auto rounded-lg border border-slate-800 bg-[#0B0F14] p-3 font-mono text-[11px] leading-relaxed text-slate-300">
                        {selectedFile.hexPreview.join('\n') || 'Archivo vacío'}
                      </pre>
                    </div>
                    <div>
                      <div className="mb-1.5 text-slate-400">
                        Cadenas ASCII legibles ({selectedFile.extractedStrings.length})
                      </div>
                      <div className="max-h-52 overflow-auto rounded-lg border border-slate-800 bg-[#0B0F14] p-3 font-mono text-[11px] text-slate-300">
                        {selectedFile.extractedStrings.length > 0
                          ? selectedFile.extractedStrings.map((s, idx) => (
                              <div key={idx} className="truncate py-0.5">
                                {s}
                              </div>
                            ))
                          : 'Sin cadenas legibles.'}
                      </div>
                    </div>
                  </div>
                )}

                {inspectorTab === 'informes' && (
                  <div>
                    {reports ? (
                      <div className="space-y-4">
                        {reports.warnings.length > 0 && (
                          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-amber-200">
                            {reports.warnings.map((w, i) => (
                              <div key={i}>{w}</div>
                            ))}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            disabled={isZipping}
                            onClick={handleDownloadAllZip}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-[#107C10] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#149414] cursor-pointer"
                          >
                            <Download className="h-3.5 w-3.5" />
                            <span>{isZipping ? 'Empaquetando...' : 'Descargar todo (.zip)'}</span>
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              triggerFileDownload(
                                new Blob([reports.reportJson], { type: 'application/json' }),
                                'PuenteX_Report.json'
                              )
                            }
                            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
                          >
                            PuenteX_Report.json
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              triggerFileDownload(
                                new Blob([reports.reportHtml], { type: 'text/html' }),
                                'PuenteX_Report.html'
                              )
                            }
                            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
                          >
                            PuenteX_Report.html
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              triggerFileDownload(
                                new Blob([reports.compatIni], { type: 'text/plain' }),
                                'PuenteX_Compat.ini'
                              )
                            }
                            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
                          >
                            PuenteX_Compat.ini
                          </button>

                          {reports.win32ShimCpp && (
                            <button
                              type="button"
                              onClick={() =>
                                triggerFileDownload(
                                  new Blob([reports.win32ShimCpp!], { type: 'text/plain' }),
                                  'PuenteX_Win32_Shim.cpp'
                                )
                              }
                              className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
                            >
                              PuenteX_Win32_Shim.cpp
                            </button>
                          )}
                        </div>

                        <div>
                          <div className="mb-1.5 text-slate-400">Vista previa de PuenteX_Compat.ini</div>
                          <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-[#0B0F14] p-3 font-mono text-[11px] text-emerald-300">
                            {reports.compatIni}
                          </pre>
                        </div>
                      </div>
                    ) : (
                      <div className="rounded-lg border border-slate-800 bg-[#0B0F14] p-6 text-center text-slate-400">
                        Pulsa <strong className="text-slate-200">Preparar paquete e informes</strong> para generar INI, JSON, HTML y lanzadores aplicables al análisis real.
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {/* Operation Log */}
      <div className="mt-6 rounded-xl border border-slate-800 bg-[#121820]">
        <button
          type="button"
          onClick={() => setShowLogs((v) => !v)}
          className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-semibold text-slate-200 cursor-pointer"
        >
          <span className="flex items-center gap-2">
            <Terminal className="h-3.5 w-3.5 text-emerald-400" />
            <span>Registro técnico de operaciones ({logs.length})</span>
          </span>
          <span className="text-slate-400">{showLogs ? 'Ocultar' : 'Mostrar'}</span>
        </button>

        {showLogs && (
          <div className="max-h-44 overflow-y-auto border-t border-slate-800 bg-[#0B0F14] px-4 py-3 font-mono text-[11px]">
            {logs.map((entry) => (
              <div key={entry.id} className="flex items-start gap-3 py-1">
                <span className="text-slate-500 tabular-nums shrink-0">{entry.timestamp}</span>
                <span
                  className={
                    entry.level === 'ok'
                      ? 'text-emerald-400 shrink-0'
                      : entry.level === 'aviso'
                      ? 'text-amber-300 shrink-0'
                      : entry.level === 'error'
                      ? 'text-red-400 shrink-0'
                      : 'text-sky-400 shrink-0'
                  }
                >
                  [{entry.operation}]
                </span>
                <span className="text-slate-300">{entry.detail}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Explicit Authorization Modal for Emulator Execution */}
      {showEmuModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-[#121820] p-6">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h3 className="text-base font-semibold text-white">
                  Autorización para iniciar mediante emulador
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  PuenteX nunca ejecuta programas externos ni descarga componentes automáticamente sin tu permiso explícito.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowEmuModal(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-5 space-y-3 rounded-lg border border-slate-800 bg-[#0B0F14] p-4 text-xs">
              <div className="flex justify-between gap-4">
                <span className="text-slate-400">Ejecutable analizado</span>
                <span className="font-mono text-slate-200">{summary.entryFile?.relativePath ?? 'N/A'}</span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-400">Motor necesario</span>
                <span className="font-mono text-amber-300">{recommendedEmu}</span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-400">Ruta configurada</span>
                <span className="font-mono text-slate-300 truncate max-w-[260px]">{configuredPath}</span>
              </div>
            </div>

            {!reports?.launchBat && (
              <p className="mt-4 text-xs text-red-400">
                No se generó lanzador: el archivo está dañado, bloqueado por validación de ruta o no es ejecutable en Windows.
              </p>
            )}

            <div className="mt-6 flex flex-wrap items-center justify-end gap-2.5">
              <button
                type="button"
                onClick={() => {
                  setShowEmuModal(false);
                  onGoToEmulators();
                }}
                className="rounded-lg border border-slate-700 bg-[#1A222D] px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
              >
                Configurar motores
              </button>
              <button
                type="button"
                onClick={() => setShowEmuModal(false)}
                className="rounded-lg border border-slate-800 px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="button"
                disabled={!reports?.launchBat}
                onClick={handleAuthorizedEmulatorExport}
                className="rounded-lg bg-[#107C10] px-4 py-2 text-xs font-medium text-white hover:bg-[#149414] disabled:opacity-40 cursor-pointer"
              >
                Autorizar y descargar Lanzar_en_PC.bat
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
