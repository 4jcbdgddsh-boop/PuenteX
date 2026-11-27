import React, { useRef, useState } from 'react';
import { Upload, FolderOpen, FileCode2, ShieldCheck, ArrowRight } from 'lucide-react';
import { buildSyntheticTestSamples, collectFilesFromDataTransfer } from '../analyzers';

interface DropZoneHeroProps {
  onFilesLoaded: (items: { file: File; path: string }[]) => void;
  onRawBuffersLoaded: (items: { buffer: ArrayBuffer; name: string; path: string }[]) => void;
  isProcessing: boolean;
}

export const DropZoneHero: React.FC<DropZoneHeroProps> = ({
  onFilesLoaded,
  onRawBuffersLoaded,
  isProcessing
}) => {
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isDragging) setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);

    if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
      const collected = await collectFilesFromDataTransfer(e.dataTransfer.items);
      if (collected.length > 0) {
        onFilesLoaded(collected);
      }
    } else if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const items = Array.from(e.dataTransfer.files).map((file) => ({
        file,
        path: file.name
      }));
      onFilesLoaded(items);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    const items = Array.from(files).map((file) => ({
      file,
      path: (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name
    }));
    onFilesLoaded(items);
    e.target.value = '';
  };

  const handleLoadSyntheticSamples = () => {
    const samples = buildSyntheticTestSamples();
    const cfgBuf = new TextEncoder().encode(samples.configText).buffer;
    onRawBuffersLoaded([
      { buffer: samples.xex2Buffer, name: 'default.xex', path: 'Muestra_Xbox/default.xex' },
      { buffer: samples.xbeBuffer, name: 'xbox_orig.xbe', path: 'Muestra_Xbox/xbox_orig.xbe' },
      { buffer: samples.peXboxBuffer, name: 'GameGDK.exe', path: 'Muestra_Xbox/GameGDK.exe' },
      { buffer: cfgBuf, name: 'MicrosoftGame.config', path: 'Muestra_Xbox/MicrosoftGame.config' },
      { buffer: samples.malformedBuffer, name: 'corrupto.exe', path: 'Muestra_Xbox/corrupto.exe' }
    ]);
  };

  return (
    <section className="mx-auto max-w-5xl px-6 py-10">
      <div className="mb-8 max-w-3xl">
        <p className="text-sm font-medium text-emerald-400">
          Analizador binario y capa de compatibilidad Xbox para PC
        </p>
        <h1 className="mt-2 text-4xl font-semibold tracking-tight text-slate-100 sm:text-5xl text-balance">
          Inspección real de binarios y compatibilidad para Windows
        </h1>
        <p className="mt-4 text-base leading-relaxed text-slate-400">
          PuenteX lee las cabeceras binarias reales, tablas de importación y manifiestos de juegos Xbox para clasificar con precisión si requieren emulación (Xenia / Cxbx-Reloaded), adaptación de código fuente o si funcionan en Windows.
        </p>
      </div>

      <div
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`relative flex min-h-[320px] flex-col items-center justify-center rounded-xl border-2 border-dashed px-8 py-12 text-center transition-colors duration-150 ${
          isDragging
            ? 'border-emerald-500 bg-emerald-500/10'
            : 'border-slate-700/80 bg-[#121820] hover:border-slate-600'
        }`}
      >
        <div
          className={`mb-5 flex h-16 w-16 items-center justify-center rounded-xl border transition-colors ${
            isDragging
              ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-400'
              : 'border-slate-700 bg-[#1A222D] text-slate-300'
          }`}
        >
          <Upload className="h-7 w-7" strokeWidth={1.75} />
        </div>

        <h2 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">
          Arrastra el archivo
        </h2>
        <p className="mt-2 max-w-lg text-sm text-slate-400">
          Suelta aquí tu carpeta o archivos individuales (<span className="font-mono text-slate-300">.xex</span>, <span className="font-mono text-slate-300">.xbe</span>, <span className="font-mono text-slate-300">.xvd</span>, <span className="font-mono text-slate-300">.exe</span>, <span className="font-mono text-slate-300">.dll</span>, <span className="font-mono text-slate-300">MicrosoftGame.config</span>).
        </p>

        <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            disabled={isProcessing}
            onClick={() => folderInputRef.current?.click()}
            className="inline-flex items-center gap-2 rounded-lg bg-[#107C10] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#149414] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FolderOpen className="h-4 w-4" />
            <span>{isProcessing ? 'Analizando...' : 'Seleccionar carpeta'}</span>
          </button>

          <button
            type="button"
            disabled={isProcessing}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#1A222D] px-5 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileCode2 className="h-4 w-4" />
            <span>Seleccionar archivo</span>
          </button>
        </div>

        <button
          type="button"
          onClick={handleLoadSyntheticSamples}
          className="mt-6 inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 underline-offset-4 hover:text-emerald-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
        >
          <span>Cargar batería de muestras sintéticas (XEX2, XBE, PE32+, XML y dañado)</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </button>

        <input ref={fileInputRef} type="file" multiple onChange={handleFileChange} className="hidden" />
        <input
          ref={folderInputRef}
          type="file"
          multiple
          {...({ webkitdirectory: '', directory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
          onChange={handleFileChange}
          className="hidden"
        />
      </div>

      <div className="mt-8 flex items-start gap-3 rounded-xl border border-slate-800 bg-[#121820] px-5 py-4 text-xs text-slate-300">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
        <p className="leading-relaxed">
          <strong className="text-white">Modo de solo lectura y validación estricta:</strong> PuenteX nunca modifica tus archivos originales ni ejecuta binarios desconocidos durante el análisis. Todos los desplazamientos y tamaños de cabecera se validan antes de leerse para detectar archivos truncados o malformados.
        </p>
      </div>
    </section>
  );
};
