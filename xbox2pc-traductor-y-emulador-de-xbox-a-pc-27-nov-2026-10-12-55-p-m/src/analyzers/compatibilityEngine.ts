import {
  BinaryFormat,
  CompatibilityAssessment,
  ImportEntry,
  ValidationIssue,
  XboxGeneration
} from '../types/puentex';

export interface ClassificationInput {
  fileName: string;
  format: BinaryFormat;
  generation: XboxGeneration;
  architecture: string;
  isMalformed: boolean;
  isEncryptedOrSigned: boolean;
  imports: ImportEntry[];
  validationIssues: ValidationIssue[];
  adaptedConfigText?: string;
}

export function classifyCompatibility(input: ClassificationInput): CompatibilityAssessment {
  const {
    fileName,
    format,
    generation,
    architecture,
    isMalformed,
    isEncryptedOrSigned,
    imports,
    validationIssues,
    adaptedConfigText
  } = input;

  const consoleOnlyLibs = imports
    .filter((i) => i.classification === 'xbox_console_only' || i.classification === 'directx_console')
    .map((i) => i.library);

  // 1. Corrupted / Malformed -> No compatible
  if (isMalformed || format === 'MALFORMED') {
    return {
      category: 'No compatible',
      summary: 'El archivo presenta errores estructurales o está truncado.',
      technicalReasons: [
        'Las cabeceras binarias o desplazamientos no superaron la validación de límites.',
        ...validationIssues.filter((v) => v.severity === 'error').map((v) => v.message)
      ],
      missingDependencies: [],
      functionsNeedingImplementation: [],
      recommendedEmulator: 'No disponible',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: false,
      viabilityExplanation:
        'No es posible adaptar ni preparar un lanzador sobre un archivo corrupto o incompleto.'
    };
  }

  // 2. Xbox 360 (.xex / PowerPC) -> Requiere emulación o un entorno compatible
  if (format === 'XEX2' || format === 'XEX1' || architecture.includes('PowerPC')) {
    return {
      category: 'Requiere emulación o un entorno compatible',
      summary: 'Ejecutable PowerPC Big-Endian de Xbox 360; requiere recompilación JIT y emulación de GPU Xenos.',
      technicalReasons: [
        `El binario utiliza instrucciones ${architecture} (Big-Endian), incompatibles de forma nativa con procesadores x86/x64 de PC.`,
        'La GPU Xenos de Xbox 360 utiliza memoria eDRAM y microcódigo de shaders propio.',
        isEncryptedOrSigned
          ? 'El módulo contiene cabecera de seguridad/cifrado de Xbox 360.'
          : 'El módulo conserva formato de consola XEX.'
      ],
      missingDependencies: consoleOnlyLibs.length > 0 ? consoleOnlyLibs : ['xboxkrnl.exe', 'xam.xex'],
      functionsNeedingImplementation: [
        'Recompilación PowerPC -> x86_64',
        'Traducción GPU Xenos -> Vulkan / Direct3D 12',
        'Decodificación de audio hardware XMA2 -> WASAPI',
        'Syscalls de xboxkrnl.exe y xam.xex'
      ],
      recommendedEmulator: 'Xenia',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: true,
      viabilityExplanation:
        'Un binario PowerPC .xex no puede traducirse mediante cambios de configuración ni plantillas Win32. PuenteX prepara el perfil para ejecutarlo con Xenia.'
    };
  }

  // 3. Original Xbox (.xbe) -> Requiere emulación o un entorno compatible
  if (format === 'XBE') {
    return {
      category: 'Requiere emulación o un entorno compatible',
      summary: 'Ejecutable XBE de Xbox Original; requiere emulación o capa HLE específica como Cxbx-Reloaded.',
      technicalReasons: [
        'El kernel xboxkrnl.exe expone llamadas por ordinales exclusivas de consola y mapa de memoria física contigua.',
        'Los gráficos utilizan extensiones NV2A y pushbuffers de Xbox D3D8 no presentes en Direct3D 8 de PC.',
        'El Entry Point y el Kernel Thunk están codificados mediante claves XOR de Xbox.'
      ],
      missingDependencies: consoleOnlyLibs.length > 0 ? consoleOnlyLibs : ['xboxkrnl.exe', 'D3D8 (Xbox NV2A)'],
      functionsNeedingImplementation: [
        'Resolución de ordinales del kernel xboxkrnl.exe',
        'Traducción de pushbuffers NV2A a Direct3D 9/11',
        'Emulación de memoria física contigua'
      ],
      recommendedEmulator: 'Cxbx-Reloaded',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: true,
      viabilityExplanation:
        'PuenteX valida las claves XOR y prepara el perfil y lanzador para ejecutar el .xbe mediante Cxbx-Reloaded.'
    };
  }

  // 4. XVD Container -> No compatible (encrypted/closed) or Información insuficiente (unencrypted container)
  if (format === 'XVD') {
    return {
      category: isEncryptedOrSigned ? 'No compatible' : 'Información insuficiente',
      summary: isEncryptedOrSigned
        ? 'Contenedor XVD cifrado de Xbox One / Series X|S.'
        : 'Contenedor XVD sin cifrado de volumen; requiere extracción para analizar los binarios internos.',
      technicalReasons: [
        isEncryptedOrSigned
          ? 'El volumen XVD tiene cifrado de consola activo (bit 0x04 desactivado en VolumeFlags).'
          : 'El contenedor empaqueta particiones virtuales; el archivo ejecutable interno no está directamente expuesto.',
        'No existe emulador público capaz de ejecutar paquetes comerciales cifrados de Xbox One o Series X|S en PC.'
      ],
      missingDependencies: ['Herramienta de montaje/extracción XVD y binarios internos legibles'],
      functionsNeedingImplementation: ['Desempaquetado del volumen XVD a carpeta NTFS local'],
      recommendedEmulator: 'No disponible',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: false,
      viabilityExplanation:
        'Un paquete comercial XVD no puede ejecutarse en PC ni convertirse modificando un manifiesto.'
    };
  }

  // 5. PE32 / PE32+ for Xbox One / Series X|S
  if (
    (format === 'PE32' || format === 'PE32+') &&
    (generation === 'Xbox One' ||
      generation === 'Xbox Series X' ||
      generation === 'Xbox Series S' ||
      generation === 'Xbox Series X|S')
  ) {
    const hasExclusiveApi = imports.some(
      (i) => i.classification === 'directx_console' || i.classification === 'xbox_console_only'
    );
    const hasGdkShared = imports.some((i) => i.classification === 'gdk_shared');

    return {
      category: hasExclusiveApi
        ? 'Adaptable mediante código fuente'
        : hasGdkShared
        ? 'Compatible parcialmente'
        : 'Adaptable mediante código fuente',
      summary: hasExclusiveApi
        ? `Binario x86_64 (${generation}) que enlaza APIs exclusivas de consola (${consoleOnlyLibs.join(', ')}).`
        : `Binario x86_64 (${generation}) con dependencias GDK potencialmente portables a Windows Desktop.`,
      technicalReasons: [
        'La arquitectura CPU x86_64 coincide con PC Windows, pero las tablas de importación enlazan módulos exclusivos de consola.',
        hasExclusiveApi
          ? 'Las bibliotecas *_xs.dll / *_x.dll (como d3d12_xs, xg_xs o dstorage_xs) requieren sustitución en el código fuente por DirectX 12 / DirectStorage de Windows.'
          : 'Requiere verificar el runtime GDK de escritorio (XGameRuntime) y servicios de plataforma Windows.'
      ],
      missingDependencies: consoleOnlyLibs.length > 0 ? consoleOnlyLibs : ['Entorno GDK / APIs de consola'],
      functionsNeedingImplementation: imports
        .filter((i) => i.classification === 'directx_console' || i.classification === 'xbox_console_only')
        .flatMap((i) => i.functions.map((fn) => `${i.library}!${fn}`))
        .slice(0, 16),
      recommendedEmulator: 'Ninguno (Nativo / Capa Win32)',
      canGenerateWin32ShimTemplate: true,
      canGenerateLaunchScript: false,
      viabilityExplanation:
        'Un paquete comercial de Xbox One o Series X|S no se convierte en un EXE de Windows editando manifiestos. Solo en proyectos GDK con código fuente autorizado puede prepararse una ruta de portabilidad a Windows Desktop.'
    };
  }

  // 6. Standard Windows PE32 / PE32+ -> Compatible con Windows nativo
  if ((format === 'PE32' || format === 'PE32+') && generation === 'Windows PC (x86/x64)') {
    const unknownImports = imports.filter((i) => i.classification === 'unknown').map((i) => i.library);
    return {
      category: unknownImports.length > 0 ? 'Compatible parcialmente' : 'Compatible con Windows nativo',
      summary:
        unknownImports.length > 0
          ? 'Binario PE de Windows con dependencias de terceros por verificar en la carpeta.'
          : 'Ejecutable o biblioteca estándar de Windows (PE32/PE32+) sin dependencias exclusivas de consola.',
      technicalReasons: [
        `Arquitectura ${architecture} compatible directamente con Windows.`,
        imports.length > 0
          ? `Se comprobaron ${imports.length} bibliotecas importadas en formato Win32.`
          : 'No se detectaron importaciones exclusivas de consola en la cabecera.'
      ],
      missingDependencies: unknownImports,
      functionsNeedingImplementation: [],
      recommendedEmulator: 'Ninguno (Nativo / Capa Win32)',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: unknownImports.length === 0,
      viabilityExplanation:
        'Este archivo ya está compilado para Windows PC. Verifica únicamente que las DLL externas referenciadas estén presentes.'
    };
  }

  // 7. Config XML (MicrosoftGame.config / AppxManifest.xml)
  if (format === 'XML_CONFIG') {
    const isAdaptable = Boolean(adaptedConfigText);
    return {
      category: isAdaptable ? 'Compatible parcialmente' : 'Compatible con Windows nativo',
      summary: isAdaptable
        ? 'Manifiesto GDK de consola; su configuración XML es adaptable a Windows.Desktop, pero no convierte binarios compilados.'
        : 'Archivo de configuración legible en Windows.',
      technicalReasons: [
        isAdaptable
          ? 'Declara TargetDeviceFamily orientado a consola Xbox.'
          : 'No contiene restricciones exclusivas de hardware de consola.'
      ],
      missingDependencies: [],
      functionsNeedingImplementation: [],
      recommendedEmulator: 'Ninguno (Nativo / Capa Win32)',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: false,
      viabilityExplanation: isAdaptable
        ? `La adaptación de ${fileName} únicamente prepara el manifiesto para un proyecto GDK de Windows Desktop; el ejecutable principal debe compilarse para Windows.`
        : 'Archivo auxiliar de configuración válido en PC.'
    };
  }

  // 8. Audio / Assets / ISO / Unknown
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.xma') || lower.endsWith('.xwb') || lower.endsWith('.xsb')) {
    return {
      category: 'Compatible parcialmente',
      summary: 'Audio propietario de consola (XMA/XACT); requiere conversión previa a PCM / WASAPI.',
      technicalReasons: [
        'El códec XMA/XMA2 requiere decodificación hacia WAV/PCM para reproducirse nativamente en Windows.'
      ],
      missingDependencies: ['Decodificador XMA2 -> PCM (WASAPI)'],
      functionsNeedingImplementation: ['Decodificación de tramas XMA2'],
      recommendedEmulator: 'Ninguno (Nativo / Capa Win32)',
      canGenerateWin32ShimTemplate: false,
      canGenerateLaunchScript: false,
      viabilityExplanation: 'Los recursos multimedia de consola pueden convertirse para proyectos con código fuente.'
    };
  }

  return {
    category: 'Información insuficiente',
    summary: 'Archivo de datos, imagen sin extraer o formato binario sin evidencias suficientes.',
    technicalReasons: [
      'No se encontraron cabeceras ejecutables concluyentes (XBEH, XEX2, MZ/PE, msft-xvd) en el fragmento analizado.'
    ],
    missingDependencies: [],
    functionsNeedingImplementation: [],
    recommendedEmulator: 'No disponible',
    canGenerateWin32ShimTemplate: false,
    canGenerateLaunchScript: false,
    viabilityExplanation: 'Carga también el ejecutable principal y el manifiesto MicrosoftGame.config para obtener un diagnóstico completo.'
  };
}
