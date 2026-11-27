import React, { useState } from 'react';
import { ExternalLink, History, Play, ShieldAlert, Trash2 } from 'lucide-react';
import { AnalysisHistoryEntry, EmulatorConfig } from '../types/puentex';
import { formatBytes } from '../analyzers/binaryReader';
import { sanitizeWindowsPath } from '../generators/reportGenerator';

interface EmulatorsViewProps {
  config: EmulatorConfig;
  onChangeConfig: (next: EmulatorConfig) => void;
  history: AnalysisHistoryEntry[];
  onClearHistory: () => void;
}

export const EmulatorsView: React.FC<EmulatorsViewProps> = ({
  config,
  onChangeConfig,
  history,
  onClearHistory
}) => {
  const [xeniaCheckMsg, setXeniaCheckMsg] = useState<string | null>(null);
  const [cxbxCheckMsg, setCxbxCheckMsg] = useState<string | null>(null);

  const validateEmulatorPath = (rawPath: string, expectedName: string): string => {
    const check = sanitizeWindowsPath(rawPath);
    if (!check.safe) {
      return `Error de seguridad: ${check.reason}`;
    }
    if (!check.value.toLowerCase().endsWith('.exe')) {
      return `Advertencia: la ruta debe apuntar a un ejecutable .exe (${expectedName}).`;
    }
    return `Ruta válida sintácticamente (${check.value}). Nota: el navegador web no puede verificar archivos del disco C:\\; usa PuenteX_Emulador.exe o Lanzar_en_PC.bat en Windows para verificar su existencia física.`;
  };

  return (
    <section className="mx-auto max-w-6xl px-6 py-8">
      <div className="mb-8">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Administrador de motores de ejecución e historial
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
          Configura las rutas de Xenia y Cxbx-Reloaded, revisa sus parámetros de ejecución admitidos o abre sus descargas oficiales si aún no están instalados. PuenteX nunca descarga ni inicia programas sin tu autorización.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Xenia */}
        <div className="rounded-xl border border-slate-800 bg-[#121820] p-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-base font-semibold text-white">Xenia Canary (Xbox 360 — .xex)</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Recompilación PowerPC Xenon y GPU Xenos
              </p>
            </div>
            <Play className="h-4 w-4 text-emerald-400" />
          </div>

          <div className="mt-4 space-y-4 text-xs">
            <div>
              <label className="block text-slate-400">Ruta del ejecutable en Windows</label>
              <div className="mt-1.5 flex gap-2">
                <input
                  type="text"
                  value={config.xeniaPath}
                  onChange={(e) => {
                    onChangeConfig({ ...config, xeniaPath: e.target.value });
                    setXeniaCheckMsg(null);
                  }}
                  placeholder="C:\Emuladores\Xenia\xenia_canary.exe"
                  className="flex-1 rounded-lg border border-slate-800 bg-[#0B0F14] px-3 py-2 font-mono text-slate-200 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setXeniaCheckMsg(validateEmulatorPath(config.xeniaPath, 'xenia_canary.exe'))}
                  className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Validar ruta
                </button>
              </div>
              {xeniaCheckMsg && (
                <p className="mt-2 flex items-start gap-1.5 text-[11px] text-slate-300">
                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
                  <span>{xeniaCheckMsg}</span>
                </p>
              )}
            </div>

            <div>
              <label className="block text-slate-400">Parámetro gráfico admitido</label>
              <div className="mt-1.5 flex gap-2">
                {(['vulkan', 'd3d12'] as const).map((backend) => (
                  <button
                    key={backend}
                    type="button"
                    onClick={() => onChangeConfig({ ...config, xeniaBackend: backend })}
                    className={`rounded-lg border px-3.5 py-2 font-mono transition-colors cursor-pointer ${
                      config.xeniaBackend === backend
                        ? 'border-emerald-500 bg-emerald-500/15 text-emerald-300'
                        : 'border-slate-800 bg-[#0B0F14] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    --gpu={backend}
                  </button>
                ))}
              </div>
              <p className="mt-2 font-mono text-[11px] text-slate-500">
                Parámetros compatibles: --gpu=vulkan | --gpu=d3d12 | --vsync=true | &lt;ruta.xex&gt;
              </p>
            </div>

            <div className="border-t border-slate-800 pt-3">
              <a
                href="https://github.com/xenia-canary/xenia-canary/releases"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:underline"
              >
                <span>Abrir página oficial de descarga de Xenia Canary</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>
        </div>

        {/* Cxbx-Reloaded */}
        <div className="rounded-xl border border-slate-800 bg-[#121820] p-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-base font-semibold text-white">Cxbx-Reloaded (Xbox Original — .xbe)</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Capa HLE para kernel xboxkrnl y gráficos NV2A
              </p>
            </div>
            <Play className="h-4 w-4 text-sky-400" />
          </div>

          <div className="mt-4 space-y-4 text-xs">
            <div>
              <label className="block text-slate-400">Ruta del ejecutable en Windows</label>
              <div className="mt-1.5 flex gap-2">
                <input
                  type="text"
                  value={config.cxbxPath}
                  onChange={(e) => {
                    onChangeConfig({ ...config, cxbxPath: e.target.value });
                    setCxbxCheckMsg(null);
                  }}
                  placeholder="C:\Emuladores\Cxbx-Reloaded\cxbx.exe"
                  className="flex-1 rounded-lg border border-slate-800 bg-[#0B0F14] px-3 py-2 font-mono text-slate-200 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setCxbxCheckMsg(validateEmulatorPath(config.cxbxPath, 'cxbx.exe'))}
                  className="rounded-lg border border-slate-700 bg-[#1A222D] px-3 py-2 font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Validar ruta
                </button>
              </div>
              {cxbxCheckMsg && (
                <p className="mt-2 flex items-start gap-1.5 text-[11px] text-slate-300">
                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
                  <span>{cxbxCheckMsg}</span>
                </p>
              )}
            </div>

            <div>
              <label className="block text-slate-400">Backend de vídeo</label>
              <div className="mt-1.5 flex gap-2">
                {(['d3d9', 'opengl'] as const).map((backend) => (
                  <button
                    key={backend}
                    type="button"
                    onClick={() => onChangeConfig({ ...config, cxbxVideoBackend: backend })}
                    className={`rounded-lg border px-3.5 py-2 font-mono transition-colors cursor-pointer ${
                      config.cxbxVideoBackend === backend
                        ? 'border-emerald-500 bg-emerald-500/15 text-emerald-300'
                        : 'border-slate-800 bg-[#0B0F14] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {backend.toUpperCase()}
                  </button>
                ))}
              </div>
              <p className="mt-2 font-mono text-[11px] text-slate-500">
                Parámetros compatibles: /load &quot;&lt;ruta.xbe&gt;&quot;
              </p>
            </div>

            <div className="border-t border-slate-800 pt-3">
              <a
                href="https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/releases"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:underline"
              >
                <span>Abrir página oficial de descarga de Cxbx-Reloaded</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>
        </div>
      </div>

      {/* Analysis History */}
      <div className="mt-8 rounded-xl border border-slate-800 bg-[#121820]">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-slate-400" />
            <h2 className="text-sm font-semibold text-white">Historial de análisis ({history.length})</h2>
          </div>
          {history.length > 0 && (
            <button
              type="button"
              onClick={onClearHistory}
              className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-red-400 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Vaciar historial</span>
            </button>
          )}
        </div>

        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-5 py-3">Fecha</th>
                  <th className="px-5 py-3">Paquete</th>
                  <th className="px-5 py-3">Generación</th>
                  <th className="px-5 py-3">Clasificación</th>
                  <th className="px-5 py-3 text-right">Archivos / Tamaño</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {history.map((item) => (
                  <tr key={item.id} className="hover:bg-[#171F29]">
                    <td className="px-5 py-3 font-mono text-slate-400 tabular-nums">{item.timestamp}</td>
                    <td className="px-5 py-3 font-medium text-slate-100">{item.packageName}</td>
                    <td className="px-5 py-3 text-slate-300">{item.primaryGeneration}</td>
                    <td className="px-5 py-3 text-slate-200">{item.primaryCategory}</td>
                    <td className="px-5 py-3 text-right font-mono text-slate-400 tabular-nums">
                      {item.fileCount} · {formatBytes(item.totalBytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="px-5 py-8 text-center text-xs text-slate-500">
            Aún no hay análisis registrados en esta sesión.
          </div>
        )}
      </div>
    </section>
  );
};
