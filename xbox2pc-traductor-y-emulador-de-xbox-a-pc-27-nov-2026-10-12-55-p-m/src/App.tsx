import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AnalysisHistoryEntry,
  AnalyzedFileResult,
  EmulatorConfig,
  OperationLogEntry
} from './types/puentex';
import { analyzeFileObject, analyzeRawBuffer, summarizePackage } from './analyzers';
import { GeneratedReports, generateAllReports } from './generators/reportGenerator';
import { DropZoneHero } from './components/DropZoneHero';
import { AnalysisWorkbench } from './components/AnalysisWorkbench';
import { XboxSeriesView } from './components/XboxSeriesView';
import { EmulatorsView } from './components/EmulatorsView';
import { TestsAndQualityView } from './components/TestsAndQualityView';
import { GamepadTesterView } from './components/GamepadTesterView';
import { ExeExportView } from './components/ExeExportView';

type AppTab = 'analizador' | 'seriesxs' | 'emuladores' | 'pruebas' | 'exe';

const STORAGE_EMU_KEY = 'puentex_emulator_config_v1';
const STORAGE_HIST_KEY = 'puentex_analysis_history_v1';

const DEFAULT_EMU_CONFIG: EmulatorConfig = {
  xeniaPath: 'C:\\Emuladores\\Xenia\\xenia_canary.exe',
  xeniaBackend: 'vulkan',
  cxbxPath: 'C:\\Emuladores\\Cxbx-Reloaded\\cxbx.exe',
  cxbxVideoBackend: 'd3d9',
  requireConfirmationBeforeLaunch: true
};

export default function App() {
  const [activeTab, setActiveTab] = useState<AppTab>('analizador');
  const [files, setFiles] = useState<AnalyzedFileResult[]>([]);
  const [isSyntheticSampleSet, setIsSyntheticSampleSet] = useState(false);
  const [reports, setReports] = useState<GeneratedReports | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [scanProgress, setScanProgress] = useState<{ current: number; total: number } | null>(null);
  const [logs, setLogs] = useState<OperationLogEntry[]>([]);

  const [emulatorConfig, setEmulatorConfig] = useState<EmulatorConfig>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_EMU_KEY);
      return saved ? { ...DEFAULT_EMU_CONFIG, ...JSON.parse(saved) } : DEFAULT_EMU_CONFIG;
    } catch {
      return DEFAULT_EMU_CONFIG;
    }
  });

  const [history, setHistory] = useState<AnalysisHistoryEntry[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_HIST_KEY);
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  const globalFolderInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_EMU_KEY, JSON.stringify(emulatorConfig));
    } catch {
      // Ignore storage quota errors
    }
  }, [emulatorConfig]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_HIST_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  const addLog = (level: OperationLogEntry['level'], operation: string, detail: string) => {
    const entry: OperationLogEntry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      level,
      operation,
      detail
    };
    setLogs((prev) => [entry, ...prev].slice(0, 120));
  };

  const summary = useMemo(() => summarizePackage(files), [files]);

  const recordAnalysisResult = (
    analyzed: AnalyzedFileResult[],
    sourceLabel: string,
    synthetic: boolean,
    stayInCurrentTab = false
  ) => {
    const pkgSummary = summarizePackage(analyzed);
    setFiles(analyzed);
    setIsSyntheticSampleSet(synthetic);
    setReports(null);
    if (!stayInCurrentTab) {
      setActiveTab('analizador');
    }

    addLog(
      pkgSummary.malformedCount > 0 ? 'aviso' : 'ok',
      'Análisis binario completado',
      `${analyzed.length} archivos procesados (${sourceLabel}) en modo solo lectura. Clasificación principal: ${pkgSummary.primaryCategory}.`
    );

    if (pkgSummary.malformedCount > 0) {
      addLog(
        'error',
        'Validación estructural',
        `${pkgSummary.malformedCount} archivo(s) presentaron cabeceras truncadas o inválidas.`
      );
    }

    const histEntry: AnalysisHistoryEntry = {
      id: `${Date.now()}`,
      timestamp: new Date().toLocaleString('es-ES'),
      packageName: pkgSummary.packageName,
      fileCount: pkgSummary.totalFiles,
      totalBytes: pkgSummary.totalBytes,
      primaryCategory: pkgSummary.primaryCategory,
      primaryGeneration: pkgSummary.primaryGeneration,
      entryFile: pkgSummary.entryFile?.relativePath ?? null
    };
    setHistory((prev) => [histEntry, ...prev].slice(0, 25));
  };

  const handleFilesLoaded = async (items: { file: File; path: string }[]) => {
    setIsProcessing(true);
    setScanProgress({ current: 0, total: items.length });
    addLog('info', 'Lectura iniciada', `Inspeccionando ${items.length} archivo(s) sin modificar originales...`);
    try {
      const analyzed: AnalyzedFileResult[] = [];
      for (let i = 0; i < items.length; i++) {
        analyzed.push(await analyzeFileObject(items[i].file, items[i].path));
        setScanProgress({ current: i + 1, total: items.length });
      }
      recordAnalysisResult(analyzed, 'archivos locales', false, activeTab === 'seriesxs');
    } finally {
      setIsProcessing(false);
      setScanProgress(null);
    }
  };

  const handleRawBuffersLoaded = async (
    items: { buffer: ArrayBuffer; name: string; path: string }[],
    label = 'batería sintética',
    stayInCurrentTab = false
  ) => {
    setIsProcessing(true);
    setScanProgress({ current: 0, total: items.length });
    addLog('info', 'Muestras sintéticas', `Cargando ${items.length} muestras binarias (${label})...`);
    try {
      const analyzed: AnalyzedFileResult[] = [];
      for (let i = 0; i < items.length; i++) {
        analyzed.push(await analyzeRawBuffer(items[i].buffer, items[i].name, items[i].path));
        setScanProgress({ current: i + 1, total: items.length });
      }
      recordAnalysisResult(analyzed, label, true, stayInCurrentTab);
    } finally {
      setIsProcessing(false);
      setScanProgress(null);
    }
  };

  const handleFolderPick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files;
    if (!selected || selected.length === 0) return;
    const items = Array.from(selected).map((file) => ({
      file,
      path: (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name
    }));
    void handleFilesLoaded(items);
    e.target.value = '';
  };

  const handleGenerateReports = () => {
    if (files.length === 0) return;
    const generated = generateAllReports(files, summary, emulatorConfig);
    setReports(generated);
    addLog(
      'ok',
      'Informes generados',
      `Generados PuenteX_Compat.ini, PuenteX_Report.json y PuenteX_Report.html${
        generated.win32ShimCpp ? ' + PuenteX_Win32_Shim.cpp' : ''
      }.`
    );
  };

  const handleClearGeneratedReports = () => {
    setReports(null);
    addLog('info', 'Paquete eliminado', 'Se eliminaron los informes generados sin afectar los archivos originales.');
  };

  const handleReset = () => {
    setFiles([]);
    setIsSyntheticSampleSet(false);
    setReports(null);
    setActiveTab('analizador');
    addLog('info', 'Espacio reiniciado', 'Se limpiaron los resultados de memoria.');
  };

  return (
    <div className="min-h-screen bg-[#0B0F14] text-slate-100 flex flex-col">
      {/* 3-Zone Top Bar Contract (<= 5 nav links) */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#0B0F14]/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-3.5">
          <button
            type="button"
            onClick={() => setActiveTab('analizador')}
            className="text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            PuenteX
          </button>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium">
            {(
              [
                { id: 'analizador', label: 'Analizador' },
                { id: 'seriesxs', label: 'Xbox Series X|S' },
                { id: 'emuladores', label: 'Emuladores' },
                { id: 'pruebas', label: 'Pruebas' },
                { id: 'exe', label: 'Suite .exe' }
              ] as const
            ).map((nav) => (
              <button
                key={nav.id}
                type="button"
                onClick={() => setActiveTab(nav.id)}
                className={`border-b-2 py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === nav.id
                    ? 'border-emerald-500 text-white'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                {nav.label}
              </button>
            ))}
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() => globalFolderInputRef.current?.click()}
              className="rounded-lg bg-[#107C10] px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-[#149414] whitespace-nowrap shrink-0 cursor-pointer"
            >
              Abrir carpeta
            </button>
            <input
              ref={globalFolderInputRef}
              type="file"
              multiple
              {...({ webkitdirectory: '', directory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
              onChange={handleFolderPick}
              className="hidden"
            />
          </div>
        </div>

        {/* Mobile navigation row */}
        <div className="flex items-center gap-4 overflow-x-auto border-t border-slate-800/70 px-6 py-2 md:hidden">
          {(
            [
              { id: 'analizador', label: 'Analizador' },
              { id: 'seriesxs', label: 'Xbox Series X|S' },
              { id: 'emuladores', label: 'Emuladores' },
              { id: 'pruebas', label: 'Pruebas' },
              { id: 'exe', label: 'Suite .exe' }
            ] as const
          ).map((nav) => (
            <button
              key={nav.id}
              type="button"
              onClick={() => setActiveTab(nav.id)}
              className={`text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === nav.id ? 'text-emerald-400' : 'text-slate-400'
              }`}
            >
              {nav.label}
            </button>
          ))}
        </div>
      </header>

      <main className="flex-1">
        {activeTab === 'analizador' &&
          (files.length === 0 ? (
            <DropZoneHero
              onFilesLoaded={handleFilesLoaded}
              onRawBuffersLoaded={handleRawBuffersLoaded}
              isProcessing={isProcessing}
            />
          ) : (
            <AnalysisWorkbench
              files={files}
              summary={summary}
              reports={reports}
              emulatorConfig={emulatorConfig}
              logs={logs}
              scanProgress={scanProgress}
              onGenerateReports={handleGenerateReports}
              onClearGeneratedReports={handleClearGeneratedReports}
              onAddLog={addLog}
              onReset={handleReset}
              onPickNewFiles={() => globalFolderInputRef.current?.click()}
              onGoToEmulators={() => setActiveTab('emuladores')}
            />
          ))}

        {activeTab === 'seriesxs' && (
          <XboxSeriesView
            files={files}
            summary={summary}
            emulatorConfig={emulatorConfig}
            isSyntheticSampleSet={isSyntheticSampleSet}
            onLoadLabBuffers={(items, label) => handleRawBuffersLoaded(items, label, true)}
            onPickFolder={() => globalFolderInputRef.current?.click()}
          />
        )}

        {activeTab === 'emuladores' && (
          <>
            <EmulatorsView
              config={emulatorConfig}
              onChangeConfig={setEmulatorConfig}
              history={history}
              onClearHistory={() => setHistory([])}
            />
            <GamepadTesterView />
          </>
        )}

        {activeTab === 'pruebas' && <TestsAndQualityView />}
        {activeTab === 'exe' && <ExeExportView />}
      </main>

      <footer className="border-t border-slate-800/80 py-5">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-2 px-6 text-xs text-slate-500 sm:flex-row sm:items-center">
          <span>PuenteX · Analizador binario y compatibilidad Xbox para PC</span>
          <span>Lectura segura sin modificar originales · Xenia &amp; Cxbx-Reloaded</span>
        </div>
      </footer>
    </div>
  );
}
