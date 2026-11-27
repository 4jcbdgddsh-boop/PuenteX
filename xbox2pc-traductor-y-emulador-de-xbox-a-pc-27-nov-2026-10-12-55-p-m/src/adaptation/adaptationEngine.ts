import { AnalyzedFileResult, PackageSummary } from '../types/puentex';

export type AdaptationStatus = 'adaptado_real' | 'requiere_emulador' | 'requiere_codigo_fuente' | 'no_aplicable';

export interface SubsystemAdaptationResult {
  subsystem: 'XInput (Entrada)' | 'WASAPI (Audio)' | 'DirectX (Gráficos)' | 'Rutas y Recursos' | 'Kernel y Dependencias';
  status: AdaptationStatus;
  implementedFunctions: string[];
  pendingFunctions: string[];
  technicalDetail: string;
}

export interface AdaptationPlan {
  isSourceProjectAdaptable: boolean;
  subsystems: SubsystemAdaptationResult[];
  adaptedConfigCount: number;
  validatedAdaptedFunctions: string[];
  unimplementedFunctions: string[];
  cppRealImplementation: string | null;
}

export function buildAdaptationPlan(
  results: AnalyzedFileResult[],
  summary: PackageSummary
): AdaptationPlan {
  const entry = summary.entryFile;
  const isXbox360 = summary.primaryGeneration === 'Xbox 360';
  const isXboxOrig = summary.primaryGeneration === 'Xbox Original';
  const isModernAdaptablePe = results.some((r) => r.compatibility.canGenerateWin32ShimTemplate);
  const adaptedConfigCount = results.filter((r) => Boolean(r.adaptedConfigText)).length;

  const validatedAdaptedFunctions: string[] = [];
  const unimplementedFunctions: string[] = [...summary.allFunctionsToImplement];

  // 1. XInput (Controles)
  const xinputFuncs = ['PuenteX_XInputGetState(DWORD, XINPUT_STATE*)', 'PuenteX_XInputSetState(DWORD, XINPUT_VIBRATION*)'];
  const xinputResult: SubsystemAdaptationResult = isModernAdaptablePe || summary.primaryGeneration === 'Windows PC (x86/x64)'
    ? {
        subsystem: 'XInput (Entrada)',
        status: 'adaptado_real',
        implementedFunctions: xinputFuncs,
        pendingFunctions: [],
        technicalDetail: 'Enlazado directo contra xinput1_4.dll de Windows para lectura de botones, gatillos y vibración.'
      }
    : {
        subsystem: 'XInput (Entrada)',
        status: 'requiere_emulador',
        implementedFunctions: [],
        pendingFunctions: ['XamInputGetState (Xbox 360)', 'XInputOpen / XID (Xbox Original)'],
        technicalDetail: 'El binario compilado llama al subsistema de entrada de consola; el emulador traduce estos eventos hacia XInput de PC.'
      };
  if (xinputResult.status === 'adaptado_real') validatedAdaptedFunctions.push(...xinputFuncs);

  // 2. WASAPI (Audio)
  const wasapiFuncs = ['PuenteX_InitWasapiAudio(WAVEFORMATEX**)', 'PuenteX_ShutdownWasapi()'];
  const hasXmaAudio = results.some((r) => r.name.toLowerCase().endsWith('.xma') || r.name.toLowerCase().endsWith('.xwb'));
  const wasapiResult: SubsystemAdaptationResult = isModernAdaptablePe
    ? {
        subsystem: 'WASAPI (Audio)',
        status: 'adaptado_real',
        implementedFunctions: wasapiFuncs,
        pendingFunctions: hasXmaAudio ? ['Decodificación offline/runtime de tramas XMA2'] : [],
        technicalDetail: 'Inicializa IMMDeviceEnumerator e IAudioClient en modo compartido WASAPI de Windows.'
      }
    : {
        subsystem: 'WASAPI (Audio)',
        status: 'requiere_emulador',
        implementedFunctions: [],
        pendingFunctions: hasXmaAudio ? ['Decodificación hardware XMA2 / XACT'] : ['Mezclador de audio de consola'],
        technicalDetail: 'El binario de consola usa canales de audio de hardware que requieren Xenia o Cxbx-Reloaded.'
      };
  if (wasapiResult.status === 'adaptado_real') validatedAdaptedFunctions.push(...wasapiFuncs);

  // 3. DirectX (Gráficos)
  const hasD3dConsole = results.some((r) =>
    r.imports.some((i) => i.classification === 'directx_console')
  );
  const dxFuncs = ['PuenteX_CreateD3D11DeviceAndSwapChain(HWND, ID3D11Device**, IDXGISwapChain**)'];
  let dxResult: SubsystemAdaptationResult;
  if (summary.primaryGeneration === 'Windows PC (x86/x64)' && !hasD3dConsole) {
    dxResult = {
      subsystem: 'DirectX (Gráficos)',
      status: 'adaptado_real',
      implementedFunctions: ['DirectX nativo de Windows'],
      pendingFunctions: [],
      technicalDetail: 'No se detectaron extensiones gráficas exclusivas de consola.'
    };
  } else if (isModernAdaptablePe) {
    dxResult = {
      subsystem: 'DirectX (Gráficos)',
      status: 'requiere_codigo_fuente',
      implementedFunctions: dxFuncs,
      pendingFunctions: summary.allFunctionsToImplement.filter((f) => /d3d|xg_/i.test(f)),
      technicalDetail:
        'Se provee inicialización real DX11/DXGI estándar, pero las llamadas monolíticas de consola (d3d12_x / d3d12_xs / xg_xs) requieren reemplazo en el código fuente del proyecto.'
    };
    validatedAdaptedFunctions.push(...dxFuncs);
  } else {
    dxResult = {
      subsystem: 'DirectX (Gráficos)',
      status: 'requiere_emulador',
      implementedFunctions: [],
      pendingFunctions: isXbox360
        ? ['Microcódigo de shaders Xenos y memoria eDRAM']
        : isXboxOrig
        ? ['Pushbuffers NV2A y combinadores de píxeles D3D8 Xbox']
        : ['Capa gráfica no identificable'],
      technicalDetail: 'La traducción gráfica de binarios cerrados de consola se realiza mediante Vulkan/D3D12 en el emulador.'
    };
  }

  // 4. Rutas y Recursos
  const pathFuncs = ['PuenteX_ResolveGamePath(const char*, char*, size_t)'];
  const pathResult: SubsystemAdaptationResult = {
    subsystem: 'Rutas y Recursos',
    status: adaptedConfigCount > 0 || isModernAdaptablePe ? 'adaptado_real' : 'no_aplicable',
    implementedFunctions: isModernAdaptablePe ? pathFuncs : [],
    pendingFunctions: [],
    technicalDetail:
      adaptedConfigCount > 0
        ? `Adaptados ${adaptedConfigCount} archivo(s) de configuración/manifiesto a rutas locales y Windows.Desktop.`
        : 'Las rutas virtuales de consola (D:\\, game:\\) se mapean a la carpeta local del paquete.'
  };
  if (pathResult.status === 'adaptado_real' && isModernAdaptablePe) {
    validatedAdaptedFunctions.push(...pathFuncs);
  }

  // 5. Kernel y Dependencias
  const kernelResult: SubsystemAdaptationResult = {
    subsystem: 'Kernel y Dependencias',
    status: entry?.compatibility.category === 'Compatible con Windows nativo' ? 'adaptado_real' : isModernAdaptablePe ? 'requiere_codigo_fuente' : 'requiere_emulador',
    implementedFunctions: [],
    pendingFunctions: summary.allMissingDependencies,
    technicalDetail:
      summary.allMissingDependencies.length > 0
        ? `Faltan o requieren puente ${summary.allMissingDependencies.length} dependencias de consola: ${summary.allMissingDependencies.join(', ')}.`
        : 'Sin dependencias de kernel de consola detectadas.'
  };

  let cppRealImplementation: string | null = null;
  if (isModernAdaptablePe) {
    const pendingComments =
      unimplementedFunctions.length > 0
        ? unimplementedFunctions.map((f) => `//  - PENDIENTE DE IMPLEMENTACION: ${f}`).join('\n')
        : '//  - (Sin llamadas *_x especificas extraidas de la tabla de importaciones)';

    cppRealImplementation = `// ============================================================================
// PuenteX_Win32_Shim.cpp — Adaptador modular real para proyectos GDK/Win32
// Incluye implementaciones reales de XInput, WASAPI, DX11/DXGI y resolucion de rutas.
// NO declara como convertidas las APIs propietarias de consola que requieren codigo fuente:
${pendingComments}
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <xinput.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <d3d11.h>
#include <dxgi.h>
#include <cstring>
#include <cstdio>

#pragma comment(lib, "xinput.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

namespace PuenteX {

// 1. Adaptador real de entrada (XInput 1.4 Windows)
DWORD PuenteX_XInputGetState(DWORD userIndex, XINPUT_STATE* outState) {
    if (!outState || userIndex >= XUSER_MAX_COUNT) return ERROR_INVALID_PARAMETER;
    ZeroMemory(outState, sizeof(XINPUT_STATE));
    return XInputGetState(userIndex, outState);
}

DWORD PuenteX_XInputSetState(DWORD userIndex, XINPUT_VIBRATION* vibration) {
    if (!vibration || userIndex >= XUSER_MAX_COUNT) return ERROR_INVALID_PARAMETER;
    return XInputSetState(userIndex, vibration);
}

// 2. Adaptador real de audio (WASAPI Windows)
struct WasapiSession {
    IMMDeviceEnumerator* enumerator = nullptr;
    IMMDevice* device = nullptr;
    IAudioClient* audioClient = nullptr;
    WAVEFORMATEX* mixFormat = nullptr;
};

HRESULT PuenteX_InitWasapiAudio(WasapiSession& session) {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return hr;

    hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                          __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&session.enumerator));
    if (FAILED(hr)) return hr;

    hr = session.enumerator->GetDefaultAudioEndpoint(eRender, eConsole, &session.device);
    if (FAILED(hr)) return hr;

    hr = session.device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr,
                                  reinterpret_cast<void**>(&session.audioClient));
    if (FAILED(hr)) return hr;

    hr = session.audioClient->GetMixFormat(&session.mixFormat);
    if (FAILED(hr)) return hr;

    return session.audioClient->Initialize(AUDCLNT_SHAREMODE_SHARED, 0, 10000000, 0, session.mixFormat, nullptr);
}

void PuenteX_ShutdownWasapi(WasapiSession& session) {
    if (session.mixFormat) { CoTaskMemFree(session.mixFormat); session.mixFormat = nullptr; }
    if (session.audioClient) { session.audioClient->Release(); session.audioClient = nullptr; }
    if (session.device) { session.device->Release(); session.device = nullptr; }
    if (session.enumerator) { session.enumerator->Release(); session.enumerator = nullptr; }
}

// 3. Adaptador real grafico base (DirectX 11 + DXGI)
HRESULT PuenteX_CreateD3D11DeviceAndSwapChain(
    HWND hwnd, UINT width, UINT height,
    ID3D11Device** outDevice, ID3D11DeviceContext** outContext, IDXGISwapChain** outSwapChain
) {
    if (!hwnd || !outDevice || !outContext || !outSwapChain) return E_INVALIDARG;
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = width;
    sd.BufferDesc.Height = height;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;

    D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    return D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        levels, 2, D3D11_SDK_VERSION, &sd, outSwapChain, outDevice, nullptr, outContext
    );
}

// 4. Resolucion segura de rutas virtuales de consola (D:\\ o game:\\ -> carpeta local ./)
bool PuenteX_ResolveGamePath(const char* xboxPath, char* outLocalPath, size_t outSize) {
    if (!xboxPath || !outLocalPath || outSize < 4) return false;
    const char* rel = xboxPath;
    if ((xboxPath[0] == 'd' || xboxPath[0] == 'D') && xboxPath[1] == ':' && (xboxPath[2] == '\\\\' || xboxPath[2] == '/')) {
        rel = xboxPath + 3;
    } else if (std::strncmp(xboxPath, "game:\\\\", 6) == 0 || std::strncmp(xboxPath, "game:/", 6) == 0) {
        rel = xboxPath + 6;
    }
    if (std::strstr(rel, "..") != nullptr) return false; // Bloquea traversal inseguro
    std::snprintf(outLocalPath, outSize, "./%s", rel);
    return true;
}

// 5. Registro explicito de APIs no implementadas (nunca simula exito)
HRESULT PuenteX_UnimplementedConsoleApi(const char* apiName) {
    OutputDebugStringA("[PuenteX] API de consola sin implementacion equivalente: ");
    if (apiName) OutputDebugStringA(apiName);
    OutputDebugStringA("\\n");
    return E_NOTIMPL;
}

} // namespace PuenteX
`;
  }

  return {
    isSourceProjectAdaptable: isModernAdaptablePe,
    subsystems: [xinputResult, wasapiResult, dxResult, pathResult, kernelResult],
    adaptedConfigCount,
    validatedAdaptedFunctions,
    unimplementedFunctions,
    cppRealImplementation
  };
}
