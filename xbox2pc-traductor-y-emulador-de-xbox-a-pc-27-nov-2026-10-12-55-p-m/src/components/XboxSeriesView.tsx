import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Cpu,
  Download,
  FileCode2,
  FolderOpen,
  HardDrive,
  Info,
  Layers,
  ShieldAlert
} from 'lucide-react';
import { analyzeXboxSeriesPackage, buildXboxOneAndSeriesLabSamples } from '../analyzers';
import { buildExportZip, generateAllReports, triggerFileDownload } from '../generators/reportGenerator';
import { AnalyzedFileResult, EmulatorConfig, PackageSummary } from '../types/puentex';

interface XboxSeriesViewProps {
  files: AnalyzedFileResult[];
  summary: PackageSummary;
  emulatorConfig: EmulatorConfig;
  isSyntheticSampleSet: boolean;
  onLoadLabBuffers: (
    items: { buffer: ArrayBuffer; name: string; path: string }[],
    label: string
  ) => void;
  onPickFolder: () => void;
}

export const XboxSeriesView: React.FC<XboxSeriesViewProps> = ({
  files,
  summary,
  emulatorConfig,
  isSyntheticSampleSet,
  onLoadLabBuffers,
  onPickFolder
}) => {
  const [isExporting, setIsExporting] = useState(false);

  const diagnosis = useMemo(
    () =>
      analyzeXboxSeriesPackage(files, {
        isSyntheticSampleSet
      }),
    [files, isSyntheticSampleSet]
  );

  const loadLab = (preset: 'seriesX' | 'seriesS' | 'xboxOne' | 'xvdErrors') => {
    const lab = buildXboxOneAndSeriesLabSamples();
    if (preset === 'seriesX') {
      onLoadLabBuffers(lab.seriesX, 'Laboratorio Xbox Series X (Anaconda)');
    } else if (preset === 'seriesS') {
      onLoadLabBuffers(lab.seriesS, 'Laboratorio Xbox Series S (Lockhart)');
    } else if (preset === 'xboxOne') {
      onLoadLabBuffers(lab.xboxOne, 'Laboratorio Xbox One (Durango)');
    } else {
      onLoadLabBuffers(lab.xvdDamagedAndEncrypted, 'Laboratorio XVD cifrado/truncado');
    }
  };

  const handlePrepareGdkPortabilityZip = async () => {
    if (files.length === 0 || !diagnosis.canPrepareGdkDesktopRoute) return;
    setIsExporting(true);
    try {
      const reports = generateAllReports(files, summary, emulatorConfig);
      const blob = await buildExportZip(files, reports);
      const safeName = summary.packageName.replace(/[^a-zA-Z0-9_-]/g, '_') || 'GDK_Desktop_Route';
      triggerFileDownload(blob, `${safeName}_GDK_Portabilidad_PC.zip`);
    } finally {
      setIsExporting(false);
    }
  };

  const metadataEntries = Object.entries(diagnosis.metadataSummary);

  return (
    <section className="mx-auto max-w-7xl px-6 py-8">
      {/* Header & Lab Sample Controls */}
      <div className="flex flex-col gap-5 border-b border-slate-800 pb-6 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="text-xs font-medium text-emerald-400">
            Módulo Xbox Series X|S &amp; Xbox One (GDK / XVD / PE32+)
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">
            Análisis Xbox Series X|S y portabilidad GDK a Windows
          </h1>
          <p className="mt-1.5 max-w-3xl text-sm text-slate-400">
            Identifica generación por evidencias internas (Anaconda, Lockhart, Durango, Scarlett), analiza contenedores XVD, manifiestos MicrosoftGame.config y dependencias exclusivas de consola sin falsas conversiones.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onPickFolder}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#107C10] px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-[#149414] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            <span>Analizar carpeta real</span>
          </button>
          <button
            type="button"
            onClick={() => loadLab('seriesX')}
            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Muestra Series X
          </button>
          <button
            type="button"
            onClick={() => loadLab('seriesS')}
            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Muestra Series S
          </button>
          <button
            type="button"
            onClick={() => loadLab('xboxOne')}
            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Muestra Xbox One
          </button>
          <button
            type="button"
            onClick={() => loadLab('xvdErrors')}
            className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 text-xs font-medium text-amber-300 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Muestra XVD cifrado/truncado
          </button>
        </div>
      </div>

      {/* Explicit notice for synthetic samples */}
      {diagnosis.isSyntheticSampleSet && files.length > 0 && (
        <div className="mt-5 flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-5 py-3.5 text-xs text-amber-200">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
          <p className="leading-relaxed">
            <strong>Muestra sintética de laboratorio:</strong> Los archivos actualmente inspeccionados pertenecen al laboratorio de pruebas de PuenteX para verificar formatos, arquitectura y clasificación. No son videojuegos reales ni ejecutables jugables.
          </p>
        </div>
      )}

      {files.length === 0 ? (
        <div className="mt-8 rounded-xl border border-slate-800 bg-[#121820] p-8">
          <h2 className="text-base font-semibold text-white">
            Ningún paquete Xbox cargado todavía
          </h2>
          <p className="mt-2 max-w-2xl text-sm text-slate-400">
            Carga una carpeta con archivos <span className="font-mono text-slate-300">.xvd</span>, <span className="font-mono text-slate-300">.exe</span> / <span className="font-mono text-slate-300">.dll</span> GDK y <span className="font-mono text-slate-300">MicrosoftGame.config</span>, o utiliza los botones superiores del laboratorio para cargar una muestra sintética de Xbox Series X, Series S o Xbox One.
          </p>
        </div>
      ) : (
        <div className="mt-6 space-y-6">
          {/* Top Summary Metrics */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-[#121820] p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Cpu className="h-3.5 w-3.5 text-emerald-400" />
                <span>Generación detectada</span>
              </div>
              <div className="mt-2 text-lg font-semibold text-white">
                {diagnosis.detectedGeneration}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#121820] p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Layers className="h-3.5 w-3.5 text-sky-400" />
                <span>Arquitectura</span>
              </div>
              <div className="mt-2 font-mono text-sm font-semibold text-slate-100">
                {diagnosis.architecture}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#121820] p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <FileCode2 className="h-3.5 w-3.5 text-slate-300" />
                <span>Formatos presentes</span>
              </div>
              <div className="mt-2 font-mono text-sm font-semibold text-slate-100">
                {diagnosis.formatsPresent.join(', ') || 'Ninguno'}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#121820] p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <HardDrive className="h-3.5 w-3.5 text-amber-300" />
                <span>Resultado del análisis</span>
              </div>
              <div className="mt-2 text-sm font-semibold text-amber-300">
                {diagnosis.category}
              </div>
            </div>
          </div>

          {/* Evidence & Metadata */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="rounded-xl border border-slate-800 bg-[#121820] p-5 lg:col-span-6">
              <h2 className="text-sm font-semibold text-white">
                Evidencias técnicas de generación
              </h2>
              {diagnosis.generationEvidence.length > 0 ? (
                <ul className="mt-3 list-disc space-y-2 pl-4 text-xs text-slate-300">
                  {diagnosis.generationEvidence.map((ev, i) => (
                    <li key={i}>{ev}</li>
                  ))}
                </ul>
              ) : (
                <p className="mt-3 text-xs text-slate-500">
                  No se encontraron marcadores concluyentes de generación en los archivos inspeccionados.
                </p>
              )}

              <h3 className="mt-6 border-t border-slate-800 pt-4 text-sm font-semibold text-white">
                Componentes GDK y recursos asociados
              </h3>
              <div className="mt-3 space-y-2 text-xs">
                <div>
                  <span className="text-slate-400">Componentes GDK: </span>
                  <span className="font-mono text-emerald-300">
                    {diagnosis.gdkComponentsDetected.join(', ') || 'No detectados'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">Recursos asociados: </span>
                  <span className="font-mono text-slate-300">
                    {diagnosis.associatedResources.join(', ') || 'Ninguno cargado'}
                  </span>
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#121820] p-5 lg:col-span-6">
              <h2 className="text-sm font-semibold text-white">
                Metadatos extraídos (Manifiesto / XVD / PE)
              </h2>
              {metadataEntries.length > 0 ? (
                <div className="mt-3 divide-y divide-slate-800/80 rounded-lg border border-slate-800 bg-[#0B0F14] text-xs">
                  {metadataEntries.map(([key, value]) => (
                    <div key={key} className="flex items-center justify-between gap-4 px-3.5 py-2">
                      <span className="text-slate-400">{key}</span>
                      <span className="font-mono text-right text-slate-100">{value}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-3 text-xs text-slate-500">
                  Sin metadatos estructurados disponibles (por ejemplo, archivo truncado o sin manifiesto).
                </p>
              )}
            </div>
          </div>

          {/* Dependencies & Exclusive APIs */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-[#121820] p-5">
              <h2 className="text-sm font-semibold text-white">
                APIs exclusivas de Xbox y funciones sin traducción automática
              </h2>
              <div className="mt-3 space-y-3 text-xs">
                <div>
                  <div className="text-slate-400">Bibliotecas exclusivas de consola:</div>
                  <div className="mt-1 font-mono text-amber-300">
                    {diagnosis.xboxExclusiveApis.join(' · ') || 'Ninguna detectada'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Dependencias del sistema Windows / GDK:</div>
                  <div className="mt-1 font-mono text-slate-200">
                    {diagnosis.systemDependencies.join(' · ') || 'Sin dependencias de sistema registradas'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Funciones que NO pueden traducirse automáticamente:</div>
                  {diagnosis.nonAutoTranslatableFunctions.length > 0 ? (
                    <ul className="mt-1.5 space-y-1 rounded-lg border border-slate-800 bg-[#0B0F14] p-3 font-mono text-[11px] text-orange-300">
                      {diagnosis.nonAutoTranslatableFunctions.map((fn) => (
                        <li key={fn}>{fn}</li>
                      ))}
                    </ul>
                  ) : (
                    <div className="mt-1 text-slate-500">Ninguna extraída en tabla de importaciones.</div>
                  )}
                </div>
              </div>
            </div>

            {/* Portability to Windows Desktop */}
            <div className="rounded-xl border border-slate-800 bg-[#121820] p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-sm font-semibold text-white">
                  Posibilidades de adaptación a Windows
                </h2>
                {diagnosis.canPrepareGdkDesktopRoute && (
                  <button
                    type="button"
                    disabled={isExporting}
                    onClick={handlePrepareGdkPortabilityZip}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#107C10] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#149414] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>{isExporting ? 'Empaquetando...' : 'Preparar ruta GDK Windows Desktop (.zip)'}</span>
                  </button>
                )}
              </div>

              <div className="mt-3 space-y-3 text-xs">
                <div>
                  <div className="text-emerald-400 font-medium">Componentes adaptables a Windows:</div>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-slate-300">
                    {diagnosis.adaptableComponents.length > 0 ? (
                      diagnosis.adaptableComponents.map((item, i) => <li key={i}>{item}</li>)
                    ) : (
                      <li className="text-slate-500">No hay componentes adaptables confirmados en este conjunto.</li>
                    )}
                  </ul>
                </div>

                <div>
                  <div className="text-orange-300 font-medium">Componentes que necesitan código fuente:</div>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-slate-300">
                    {diagnosis.componentsNeedingSourceCode.length > 0 ? (
                      diagnosis.componentsNeedingSourceCode.map((item, i) => <li key={i}>{item}</li>)
                    ) : (
                      <li className="text-slate-500">Ninguno detectado en tabla de importaciones.</li>
                    )}
                  </ul>
                </div>

                <div>
                  <div className="text-sky-300 font-medium">Recursos que requieren conversión:</div>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-slate-300">
                    {diagnosis.resourcesNeedingConversion.length > 0 ? (
                      diagnosis.resourcesNeedingConversion.map((item, i) => <li key={i}>{item}</li>)
                    ) : (
                      <li className="text-slate-500">Sin recursos propietarios pendientes de conversión.</li>
                    )}
                  </ul>
                </div>
              </div>
            </div>
          </div>

          {/* Technical Limitations */}
          <div className="rounded-xl border border-red-500/30 bg-[#121820] p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-red-300">
              {diagnosis.category === 'No compatible' ? (
                <ShieldAlert className="h-4 w-4 text-red-400" />
              ) : (
                <AlertTriangle className="h-4 w-4 text-amber-300" />
              )}
              <span>Limitaciones técnicas comprobadas</span>
            </div>
            <ul className="mt-3 list-disc space-y-1.5 pl-4 text-xs leading-relaxed text-slate-300">
              {diagnosis.technicalLimitations.map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </section>
  );
};
