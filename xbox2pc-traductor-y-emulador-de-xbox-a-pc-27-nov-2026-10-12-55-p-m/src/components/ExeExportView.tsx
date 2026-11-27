import React, { useState } from 'react';
import { Check, Copy, Download, Monitor, Package } from 'lucide-react';
import {
  buildDesktopArchitectureZip,
  getBatchCompilerScript,
  getCppInspectorSource,
  getDesktopCSharpSource,
  getPythonOrchestratorSource
} from '../generators/desktopSuiteGenerator';
import { triggerFileDownload } from '../generators/reportGenerator';

type SourceTab = 'csharp' | 'python' | 'cpp';

export const ExeExportView: React.FC = () => {
  const [activeTab, setActiveTab] = useState<SourceTab>('csharp');
  const [copied, setCopied] = useState(false);

  const csharpCode = getDesktopCSharpSource();
  const pythonCode = getPythonOrchestratorSource();
  const cppCode = getCppInspectorSource();

  const currentCode = activeTab === 'csharp' ? csharpCode : activeTab === 'python' ? pythonCode : cppCode;

  const handleDownloadBat = () => {
    const bat = getBatchCompilerScript();
    triggerFileDownload(new Blob([bat], { type: 'application/x-msdos-program' }), 'Crear_PuenteX_EXE.bat');
  };

  const handleDownloadSuiteZip = async () => {
    const blob = await buildDesktopArchitectureZip();
    triggerFileDownload(blob, 'PuenteX_Suite_Escritorio.zip');
  };

  const handleCopy = async () => {
    await navigator.clipboard.writeText(currentCode);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <section className="mx-auto max-w-6xl px-6 py-8">
      <div className="mb-8 flex flex-col gap-4 border-b border-slate-800 pb-6 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Suite de escritorio Windows (.exe, C++, C# y Python)
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Descarga el compilador nativo para Windows (<span className="font-mono text-slate-200">PuenteX_Emulador.exe</span> en C# .NET) junto con el analizador de bajo nivel en C++17 y el orquestador CLI en Python.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleDownloadSuiteZip}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#1A222D] px-4 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Package className="h-4 w-4" />
            <span>Suite completa (.zip)</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadBat}
            className="inline-flex items-center gap-2 rounded-lg bg-[#107C10] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#149414] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Monitor className="h-4 w-4" />
            <span>Compilar PuenteX (.exe)</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
        <div className="space-y-5 lg:col-span-4">
          <div className="rounded-xl border border-slate-800 bg-[#121820] p-5">
            <h2 className="text-sm font-semibold text-white">Arquitectura incluida</h2>
            <ul className="mt-4 space-y-3 text-xs leading-relaxed text-slate-400">
              <li className="border-b border-slate-800/80 pb-3">
                <div className="font-mono text-slate-200">PuenteX_Desktop.cs → .exe</div>
                <p className="mt-1">
                  Interfaz gráfica WinForms para Windows 10/11 con área de arrastrar y soltar, lectura de cabeceras, detección de Xenia/Cxbx-Reloaded y confirmación previa de lanzamiento.
                </p>
              </li>
              <li className="border-b border-slate-800/80 pb-3">
                <div className="font-mono text-slate-200">pe_xex_inspector.cpp</div>
                <p className="mt-1">
                  Inspector binario C++17 en modo solo lectura con comprobación estricta de desplazamientos para cabeceras XEX2, XBEH y PE.
                </p>
              </li>
              <li>
                <div className="font-mono text-slate-200">puentex_cli.py</div>
                <p className="mt-1">
                  Script de automatización en Python 3 para auditar carpetas completas de juegos y generar informes JSON estructurados.
                </p>
              </li>
            </ul>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#121820] p-5 text-xs text-slate-400">
            <div className="font-semibold text-slate-200">Cómo obtener el .exe en Windows</div>
            <p className="mt-2 leading-relaxed">
              Descarga <span className="font-mono text-slate-200">Crear_PuenteX_EXE.bat</span> y haz doble clic. Usa el compilador nativo <span className="font-mono text-slate-200">csc.exe</span> incluido en Windows para generar <span className="font-mono text-emerald-400">PuenteX_Emulador.exe</span> en segundos.
            </p>
          </div>
        </div>

        <div className="lg:col-span-8">
          <div className="rounded-xl border border-slate-800 bg-[#121820] p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-[#0B0F14] p-1">
                {(
                  [
                    { id: 'csharp', label: 'C# (.exe)' },
                    { id: 'cpp', label: 'C++17 (Binario)' },
                    { id: 'python', label: 'Python (CLI)' }
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setActiveTab(t.id)}
                    className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      activeTab === t.id ? 'bg-[#1A222D] text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#1A222D] px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copied ? 'Copiado' : 'Copiar código'}</span>
              </button>
            </div>

            <pre className="max-h-[460px] overflow-auto rounded-lg border border-slate-800 bg-[#0B0F14] p-4 font-mono text-[11px] leading-relaxed text-slate-300">
              {currentCode}
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
};
