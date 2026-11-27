import JSZip from 'jszip';

export function getDesktopCSharpSource(): string {
  return `using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace PuenteX
{
    public class AnalyzedItem
    {
        public string Path { get; set; }
        public string Format { get; set; }
        public string Generation { get; set; }
        public string Architecture { get; set; }
        public string Endianness { get; set; }
        public string Category { get; set; }
        public string RecommendedEngine { get; set; }
        public bool IsMalformed { get; set; }
        public long Size { get; set; }
    }

    public class MainForm : Form
    {
        private Panel dropPanel;
        private ListView fileList;
        private TextBox logBox;
        private TextBox txtXenia;
        private TextBox txtCxbx;
        private Button btnSelectFile;
        private Button btnSelectFolder;
        private Button btnExportReports;
        private Button btnLaunchEmu;
        private List<AnalyzedItem> analyzed = new List<AnalyzedItem>();

        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }

        public MainForm()
        {
            this.Text = "PuenteX - Analizador y Capa de Compatibilidad Xbox -> PC";
            this.Size = new Size(1020, 680);
            this.MinimumSize = new Size(860, 560);
            this.BackColor = Color.FromArgb(11, 15, 20);
            this.ForeColor = Color.FromArgb(241, 245, 249);
            this.StartPosition = FormStartPosition.CenterScreen;

            dropPanel = new Panel();
            dropPanel.Dock = DockStyle.Top;
            dropPanel.Height = 195;
            dropPanel.BackColor = Color.FromArgb(18, 24, 32);
            dropPanel.AllowDrop = true;
            dropPanel.DragEnter += (s, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
            dropPanel.DragDrop += (s, e) => LoadInputs((string[])e.Data.GetData(DataFormats.FileDrop));

            Label titleLabel = new Label {
                Text = "Arrastra el archivo",
                Font = new Font("Segoe UI", 20, FontStyle.Bold),
                ForeColor = Color.White,
                AutoSize = true,
                Location = new Point(22, 18)
            };
            Label subLabel = new Label {
                Text = "Analisis binario de solo lectura (.xex, .xbe, .xvd, .exe, .dll, MicrosoftGame.config). Nunca modifica tus archivos originales.",
                Font = new Font("Segoe UI", 9.5f),
                ForeColor = Color.FromArgb(148, 163, 184),
                AutoSize = true,
                Location = new Point(24, 58)
            };

            btnSelectFile = CreateButton("Seleccionar archivo", 24, 92, Color.FromArgb(26, 34, 45));
            btnSelectFile.Click += OnPickFiles;

            btnSelectFolder = CreateButton("Seleccionar carpeta", 190, 92, Color.FromArgb(26, 34, 45));
            btnSelectFolder.Click += OnPickFolder;

            btnExportReports = CreateButton("Generar informes", 356, 92, Color.FromArgb(16, 124, 16));
            btnExportReports.Enabled = false;
            btnExportReports.Click += OnExportReports;

            btnLaunchEmu = CreateButton("Preparar / Abrir emulador", 522, 92, Color.FromArgb(30, 58, 138));
            btnLaunchEmu.Enabled = false;
            btnLaunchEmu.Click += OnPrepareEmulator;

            Label lblXenia = new Label { Text = "Xenia (.exe):", Location = new Point(24, 146), AutoSize = true, ForeColor = Color.FromArgb(148, 163, 184) };
            txtXenia = new TextBox { Location = new Point(106, 143), Width = 320, BackColor = Color.FromArgb(11, 15, 20), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };

            Label lblCxbx = new Label { Text = "Cxbx-Reloaded:", Location = new Point(445, 146), AutoSize = true, ForeColor = Color.FromArgb(148, 163, 184) };
            txtCxbx = new TextBox { Location = new Point(545, 143), Width = 320, BackColor = Color.FromArgb(11, 15, 20), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };

            dropPanel.Controls.AddRange(new Control[] {
                titleLabel, subLabel, btnSelectFile, btnSelectFolder, btnExportReports, btnLaunchEmu,
                lblXenia, txtXenia, lblCxbx, txtCxbx
            });

            fileList = new ListView();
            fileList.Dock = DockStyle.Fill;
            fileList.View = View.Details;
            fileList.FullRowSelect = true;
            fileList.BackColor = Color.FromArgb(14, 19, 26);
            fileList.ForeColor = Color.FromArgb(226, 232, 240);
            fileList.Columns.Add("Archivo", 210);
            fileList.Columns.Add("Formato", 85);
            fileList.Columns.Add("Arquitectura", 170);
            fileList.Columns.Add("Clasificacion", 280);
            fileList.Columns.Add("Motor sugerido", 140);
            fileList.Columns.Add("Tamano", 90);

            logBox = new TextBox();
            logBox.Dock = DockStyle.Bottom;
            logBox.Height = 140;
            logBox.Multiline = true;
            logBox.ReadOnly = true;
            logBox.ScrollBars = ScrollBars.Vertical;
            logBox.BackColor = Color.FromArgb(9, 12, 16);
            logBox.ForeColor = Color.FromArgb(134, 239, 172);
            logBox.Font = new Font("Consolas", 9.5f);

            this.Controls.Add(fileList);
            this.Controls.Add(logBox);
            this.Controls.Add(dropPanel);

            DetectEmulators();
            Log("INFO", "PuenteX iniciado en modo lectura segura.");
        }

        private Button CreateButton(string text, int x, int y, Color bg)
        {
            Button b = new Button();
            b.Text = text;
            b.Location = new Point(x, y);
            b.Size = new Size(156, 36);
            b.FlatStyle = FlatStyle.Flat;
            b.BackColor = bg;
            b.ForeColor = Color.White;
            return b;
        }

        private void DetectEmulators()
        {
            string[] xeniaCandidates = { "xenia_canary.exe", "xenia.exe", @"C:\\Emulators\\Xenia\\xenia_canary.exe" };
            foreach (string p in xeniaCandidates)
            {
                if (File.Exists(p)) { txtXenia.Text = Path.GetFullPath(p); break; }
            }
            string[] cxbxCandidates = { "cxbx.exe", @"C:\\Emulators\\Cxbx-Reloaded\\cxbx.exe" };
            foreach (string p in cxbxCandidates)
            {
                if (File.Exists(p)) { txtCxbx.Text = Path.GetFullPath(p); break; }
            }
        }

        private void Log(string level, string msg)
        {
            logBox.AppendText(string.Format("[{0:HH:mm:ss}] [{1}] {2}{3}", DateTime.Now, level, msg, Environment.NewLine));
        }

        private void OnPickFiles(object sender, EventArgs e)
        {
            using (OpenFileDialog dlg = new OpenFileDialog { Multiselect = true })
            {
                if (dlg.ShowDialog() == DialogResult.OK) LoadInputs(dlg.FileNames);
            }
        }

        private void OnPickFolder(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                if (dlg.ShowDialog() == DialogResult.OK) LoadInputs(new string[] { dlg.SelectedPath });
            }
        }

        private void LoadInputs(string[] paths)
        {
            analyzed.Clear();
            fileList.Items.Clear();
            List<string> files = new List<string>();
            foreach (string p in paths)
            {
                if (Directory.Exists(p)) files.AddRange(Directory.GetFiles(p, "*.*", SearchOption.AllDirectories));
                else if (File.Exists(p)) files.Add(p);
            }

            foreach (string f in files)
            {
                AnalyzedItem item = AnalyzeBinaryReadOnly(f);
                analyzed.Add(item);
                ListViewItem row = new ListViewItem(Path.GetFileName(item.Path));
                row.SubItems.Add(item.Format);
                row.SubItems.Add(item.Architecture);
                row.SubItems.Add(item.Category);
                row.SubItems.Add(item.RecommendedEngine);
                row.SubItems.Add((item.Size / 1024.0).ToString("N1") + " KB");
                fileList.Items.Add(row);
            }

            btnExportReports.Enabled = analyzed.Count > 0;
            btnLaunchEmu.Enabled = analyzed.Count > 0;
            Log("OK", "Analizados " + analyzed.Count + " archivos sin modificar originales.");
        }

        private AnalyzedItem AnalyzeBinaryReadOnly(string path)
        {
            FileInfo fi = new FileInfo(path);
            AnalyzedItem item = new AnalyzedItem {
                Path = path,
                Format = "UNKNOWN",
                Generation = "Desconocido",
                Architecture = "Desconocida",
                Endianness = "N/A",
                Category = "Compatibilidad desconocida",
                RecommendedEngine = "No disponible",
                Size = fi.Length
            };

            if (fi.Length == 0)
            {
                item.Format = "MALFORMED";
                item.IsMalformed = true;
                item.Category = "No compatible actualmente";
                return item;
            }

            byte[] buf = new byte[Math.Min(4096, (int)fi.Length)];
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                fs.Read(buf, 0, buf.Length);
            }

            string magic4 = buf.Length >= 4 ? Encoding.ASCII.GetString(buf, 0, 4) : "";
            string ext = Path.GetExtension(path).ToLowerInvariant();

            if (magic4 == "XEX2" || magic4 == "XEX1")
            {
                item.Format = magic4;
                item.Generation = "Xbox 360";
                item.Architecture = "PowerPC Xenon 64-bit";
                item.Endianness = "Big-Endian";
                item.Category = "Requiere emulación";
                item.RecommendedEngine = "Xenia";
            }
            else if (magic4 == "XBEH")
            {
                item.Format = "XBE";
                item.Generation = "Xbox Original";
                item.Architecture = "x86 32-bit (Xbox)";
                item.Endianness = "Little-Endian";
                item.Category = "Requiere emulación";
                item.RecommendedEngine = "Cxbx-Reloaded";
            }
            else if (buf.Length >= 0x40 && buf[0] == 0x4D && buf[1] == 0x5A)
            {
                int peOff = BitConverter.ToInt32(buf, 0x3C);
                if (peOff > 0 && peOff + 24 <= buf.Length && buf[peOff] == 0x50 && buf[peOff + 1] == 0x45)
                {
                    ushort machine = BitConverter.ToUInt16(buf, peOff + 4);
                    item.Format = machine == 0x8664 ? "PE32+" : "PE32";
                    item.Architecture = machine == 0x8664 ? "x86_64 (AMD64)" : (machine == 0x014C ? "x86 32-bit" : "Machine 0x" + machine.ToString("X"));
                    item.Endianness = "Little-Endian";
                    string text = Encoding.ASCII.GetString(buf);
                    if (text.Contains("d3d12_x.dll") || text.Contains("xg_x.dll"))
                    {
                        item.Generation = "Xbox One / Series";
                        item.Category = "Requiere recompilación o adaptación del código fuente";
                    }
                    else
                    {
                        item.Generation = "Windows PC";
                        item.Category = "Compatible con Windows de forma nativa";
                    }
                    item.RecommendedEngine = "Ninguno";
                }
                else
                {
                    item.Format = "MALFORMED";
                    item.IsMalformed = true;
                    item.Category = "No compatible actualmente";
                }
            }
            else if (ext == ".xvd" && buf.Length >= 0x208 && Encoding.ASCII.GetString(buf, 0x200, 8) == "msft-xvd")
            {
                item.Format = "XVD";
                item.Generation = "Xbox One / Series";
                item.Architecture = "Contenedor XVD";
                item.Category = "No compatible actualmente";
            }
            else if (Path.GetFileName(path).Equals("MicrosoftGame.config", StringComparison.OrdinalIgnoreCase))
            {
                item.Format = "XML_CONFIG";
                item.Generation = "Xbox One / Series";
                item.Architecture = "Manifiesto XML";
                item.Category = "Compatible mediante una capa de compatibilidad";
            }

            return item;
        }

        private void OnExportReports(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog { Description = "Elige una carpeta de salida para los informes (no altera originales)" })
            {
                if (dlg.ShowDialog() != DialogResult.OK) return;
                string outDir = dlg.SelectedPath;
                StringBuilder ini = new StringBuilder();
                ini.AppendLine("[PuenteX]");
                ini.AppendLine("TotalFiles=" + analyzed.Count);
                foreach (var item in analyzed)
                {
                    ini.AppendLine("[" + Path.GetFileName(item.Path) + "]");
                    ini.AppendLine("Format=" + item.Format);
                    ini.AppendLine("Architecture=" + item.Architecture);
                    ini.AppendLine("Category=" + item.Category);
                }
                File.WriteAllText(Path.Combine(outDir, "PuenteX_Compat.ini"), ini.ToString(), Encoding.UTF8);
                Log("OK", "Informes exportados en " + outDir);
                MessageBox.Show("Informes guardados en " + outDir, "PuenteX", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void OnPrepareEmulator(object sender, EventArgs e)
        {
            AnalyzedItem target = analyzed.Find(a => a.RecommendedEngine == "Xenia" || a.RecommendedEngine == "Cxbx-Reloaded");
            if (target == null)
            {
                MessageBox.Show("Ningun archivo analizado requiere Xenia ni Cxbx-Reloaded.", "PuenteX", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string emuExe = target.RecommendedEngine == "Xenia" ? txtXenia.Text : txtCxbx.Text;
            if (string.IsNullOrWhiteSpace(emuExe) || !File.Exists(emuExe))
            {
                MessageBox.Show("Configura primero la ruta valida de " + target.RecommendedEngine + ".", "PuenteX", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            DialogResult res = MessageBox.Show(
                "Autorizas ejecutar el programa externo:\\n" + emuExe + "\\ncon el archivo:\\n" + target.Path + "?",
                "Confirmar ejecucion externa",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question
            );
            if (res == DialogResult.Yes)
            {
                Process.Start(emuExe, "\\"" + target.Path + "\\"");
                Log("INFO", "Ejecucion autorizada en " + target.RecommendedEngine);
            }
        }
    }
}
`;
}

export function getPythonOrchestratorSource(): string {
  return `#!/usr/bin/env python3
"""
PuenteX CLI — Orquestador de analisis binario en modo solo lectura.
Analiza cabeceras XBEH, XEX2, PE32/PE32+, XVD y MicrosoftGame.config sin modificar originales.
"""

import json
import os
import struct
import sys
from pathlib import Path


def inspect_file(path: Path) -> dict:
    size = path.stat().st_size
    if size == 0:
        return {"archivo": str(path), "formato": "MALFORMED", "clasificacion": "No compatible actualmente"}

    with path.open("rb") as fh:
        data = fh.read(min(size, 65536))

    magic4 = data[:4]
    if magic4 in (b"XEX2", b"XEX1") and len(data) >= 24:
        flags, pe_off, _, sec_off, opt_count = struct.unpack(">IIIII", data[4:24])
        return {
            "archivo": str(path),
            "formato": magic4.decode("ascii"),
            "generacion": "Xbox 360",
            "arquitectura": "PowerPC Xenon 64-bit",
            "endianness": "Big-Endian",
            "pe_offset": hex(pe_off),
            "cabeceras_opcionales": opt_count,
            "clasificacion": "Requiere emulación",
            "emulador_recomendado": "Xenia",
        }

    if magic4 == b"XBEH" and len(data) >= 0x178:
        base_addr, _, size_img = struct.unpack("<III", data[0x104:0x110])
        return {
            "archivo": str(path),
            "formato": "XBE",
            "generacion": "Xbox Original (2001)",
            "arquitectura": "x86 32-bit",
            "endianness": "Little-Endian",
            "base_address": hex(base_addr),
            "size_of_image": size_img,
            "clasificacion": "Requiere emulación",
            "emulador_recomendado": "Cxbx-Reloaded",
        }

    if data[:2] == b"MZ" and len(data) >= 0x40:
        pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
        if pe_off + 24 <= len(data) and data[pe_off:pe_off + 4] == b"PE\\x00\\x00":
            machine = struct.unpack("<H", data[pe_off + 4:pe_off + 6])[0]
            arch = "x86_64" if machine == 0x8664 else ("x86" if machine == 0x014C else hex(machine))
            has_xbox_dx = b"d3d12_x.dll" in data or b"xg_x.dll" in data
            return {
                "archivo": str(path),
                "formato": "PE32+" if machine == 0x8664 else "PE32",
                "arquitectura": arch,
                "endianness": "Little-Endian",
                "clasificacion": "Requiere recompilación o adaptación del código fuente" if has_xbox_dx else "Compatible con Windows de forma nativa",
            }
        return {"archivo": str(path), "formato": "MALFORMED", "clasificacion": "No compatible actualmente"}

    if len(data) >= 0x208 and data[0x200:0x208] == b"msft-xvd":
        return {
            "archivo": str(path),
            "formato": "XVD",
            "generacion": "Xbox One / Series X|S",
            "clasificacion": "No compatible actualmente",
        }

    return {"archivo": str(path), "formato": "UNKNOWN", "clasificacion": "Compatibilidad desconocida"}


def main():
    if len(sys.argv) < 2:
        print("Uso: python puentex_cli.py <archivo_o_carpeta> [salida.json]")
        sys.exit(1)

    target = Path(sys.argv[1])
    results = []
    if target.is_dir():
        for root, _, files in os.walk(target):
            for name in files:
                results.append(inspect_file(Path(root) / name))
    elif target.is_file():
        results.append(inspect_file(target))

    report = {"herramienta": "PuenteX CLI", "total": len(results), "archivos": results}
    out_path = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("PuenteX_Report.json")
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] Informe generado en {out_path} ({len(results)} archivos analizados)")


if __name__ == "__main__":
    main()
`;
}

export function getCppInspectorSource(): string {
  return `// PuenteX — Analizador binario de bajo nivel en C++17 (solo lectura, validacion de limites)
// Compilar: cl /std:c++17 /EHsc pe_xex_inspector.cpp  o  g++ -std=c++17 pe_xex_inspector.cpp -o inspector

#include <cstdint>
#include <fstream>
#include <iostream>
#include <vector>

static uint32_t readU32LE(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

static uint32_t readU32BE(const std::vector<uint8_t>& b, size_t off) {
    return (static_cast<uint32_t>(b[off]) << 24) |
           (static_cast<uint32_t>(b[off + 1]) << 16) |
           (static_cast<uint32_t>(b[off + 2]) << 8) |
           static_cast<uint32_t>(b[off + 3]);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Uso: pe_xex_inspector <ruta_binario>\\n";
        return 1;
    }

    std::ifstream file(argv[1], std::ios::binary | std::ios::ate);
    if (!file) {
        std::cerr << "[ERROR] No se pudo abrir el archivo en modo lectura.\\n";
        return 1;
    }

    std::streamsize totalSize = file.tellg();
    file.seekg(0, std::ios::beg);
    size_t readLen = static_cast<size_t>(totalSize < 65536 ? totalSize : 65536);
    std::vector<uint8_t> buf(readLen);
    if (!file.read(reinterpret_cast<char*>(buf.data()), readLen)) {
        std::cerr << "[ERROR] Lectura fallida.\\n";
        return 1;
    }

    if (buf.size() >= 24 && buf[0] == 'X' && buf[1] == 'E' && buf[2] == 'X' && buf[3] == '2') {
        uint32_t peOff = readU32BE(buf, 8);
        uint32_t optCount = readU32BE(buf, 20);
        std::cout << "Formato: XEX2 (Xbox 360 PowerPC Big-Endian)\\n";
        std::cout << "PEDataOffset: 0x" << std::hex << peOff << " | OptHeaders: " << std::dec << optCount << "\\n";
        return 0;
    }

    if (buf.size() >= 0x178 && buf[0] == 'X' && buf[1] == 'B' && buf[2] == 'E' && buf[3] == 'H') {
        uint32_t baseAddr = readU32LE(buf, 0x104);
        uint32_t numSections = readU32LE(buf, 0x11C);
        std::cout << "Formato: XBE (Xbox Original x86 Little-Endian)\\n";
        std::cout << "BaseAddress: 0x" << std::hex << baseAddr << " | Secciones: " << std::dec << numSections << "\\n";
        return 0;
    }

    if (buf.size() >= 0x40 && buf[0] == 'M' && buf[1] == 'Z') {
        uint32_t peOff = readU32LE(buf, 0x3C);
        if (peOff + 6 <= buf.size() && buf[peOff] == 'P' && buf[peOff + 1] == 'E') {
            uint16_t machine = static_cast<uint16_t>(buf[peOff + 4] | (buf[peOff + 5] << 8));
            std::cout << "Formato: PE | Machine: 0x" << std::hex << machine << "\\n";
            return 0;
        }
        std::cerr << "[ERROR] Cabecera PE truncada o invalida.\\n";
        return 2;
    }

    std::cout << "Formato no reconocido en los primeros 64 KB.\\n";
    return 0;
}
`;
}

export function getBatchCompilerScript(): string {
  const csCode = getDesktopCSharpSource();
  const base64Cs = btoa(unescape(encodeURIComponent(csCode)));

  return `@echo off
setlocal
title Compilador Nativo PuenteX_Emulador.exe
echo ====================================================================
echo   PuenteX - Compilador Nativo de Aplicacion Windows (.exe)
echo ====================================================================
echo.
set "CSC=%SystemRoot%\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe"

if not exist "%CSC%" (
  echo [ERROR] No se encontro csc.exe (.NET Framework 4.x) en este equipo Windows.
  pause
  exit /b 1
)

echo [1/3] Extrayendo codigo fuente PuenteX_Desktop.cs...
powershell -NoProfile -Command "[System.IO.File]::WriteAllBytes('PuenteX_Desktop.cs', [System.Convert]::FromBase64String('${base64Cs}'))"

echo [2/3] Compilando PuenteX_Emulador.exe...
"%CSC%" /nologo /target:winexe /out:PuenteX_Emulador.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll PuenteX_Desktop.cs

if exist "PuenteX_Emulador.exe" (
  del "PuenteX_Desktop.cs" >nul 2>&1
  echo [3/3] Listo! Se ha creado PuenteX_Emulador.exe en esta carpeta.
  start "" "PuenteX_Emulador.exe"
) else (
  echo [ERROR] Fallo la compilacion del ejecutable.
  pause
)
`;
}

export async function buildDesktopArchitectureZip(): Promise<Blob> {
  const zip = new JSZip();
  zip.file('Crear_PuenteX_EXE.bat', getBatchCompilerScript());
  zip.file('src/csharp/PuenteX_Desktop.cs', getDesktopCSharpSource());
  zip.file('src/python/puentex_cli.py', getPythonOrchestratorSource());
  zip.file('src/cpp/pe_xex_inspector.cpp', getCppInspectorSource());
  return await zip.generateAsync({ type: 'blob' });
}
