import {
  AnalyzedFileResult,
  BinaryFormat,
  CompatibilityCategory,
  XboxGeneration,
  XboxSeriesDiagnosis
} from '../types/puentex';

export function analyzeXboxSeriesPackage(
  files: AnalyzedFileResult[],
  options?: { isSyntheticSampleSet?: boolean }
): XboxSeriesDiagnosis {
  const isSyntheticSampleSet = Boolean(options?.isSyntheticSampleSet);
  const formatsPresent = Array.from(new Set(files.map((f) => f.format))) as BinaryFormat[];
  const metadataSummary: Record<string, string> = {};
  const generationEvidence: string[] = [];
  const gdkComponentsSet = new Set<string>();
  const xboxExclusiveSet = new Set<string>();
  const systemDepsSet = new Set<string>();
  const adaptableSet = new Set<string>();
  const resourcesToConvertSet = new Set<string>();
  const sourceComponentsSet = new Set<string>();
  const nonAutoTranslatableSet = new Set<string>();
  const associatedResources: string[] = [];
  const technicalLimitations: string[] = [];

  // Identify Xbox One vs Xbox Series X vs Xbox Series S from real package evidence
  let detectedGeneration: XboxGeneration = 'Desconocido';
  const allEvidences = files.flatMap((f) => f.generationEvidence);

  if (files.some((f) => f.generation === 'Xbox Series X')) {
    detectedGeneration = 'Xbox Series X';
  } else if (files.some((f) => f.generation === 'Xbox Series S')) {
    detectedGeneration = 'Xbox Series S';
  } else if (files.some((f) => f.generation === 'Xbox Series X|S')) {
    detectedGeneration = 'Xbox Series X|S';
  } else if (files.some((f) => f.generation === 'Xbox One')) {
    detectedGeneration = 'Xbox One';
  } else if (files.some((f) => f.generation === 'Xbox 360')) {
    detectedGeneration = 'Xbox 360';
  } else if (files.some((f) => f.generation === 'Xbox Original')) {
    detectedGeneration = 'Xbox Original';
  } else if (files.some((f) => f.generation === 'Windows PC (x86/x64)')) {
    detectedGeneration = 'Windows PC (x86/x64)';
  }

  allEvidences.forEach((ev) => {
    if (!generationEvidence.includes(ev)) generationEvidence.push(ev);
  });

  // Collect metadata from configs, XVDs, and PE binaries
  for (const file of files) {
    for (const fact of file.provenFacts) {
      if (
        [
          'Título visible',
          'Identidad del paquete',
          'Publicador',
          'GDK configVersion',
          'TargetDeviceFamily',
          'Variante de consola declarada',
          'StoreId',
          'ContentID (GUID)',
          'Versión de formato XVD',
          'VolumeFlags',
          'Arquitectura COFF'
        ].includes(fact.label)
      ) {
        metadataSummary[fact.label] = fact.value;
      }
    }

    if (file.format === 'XML_CONFIG' && file.name.toLowerCase() === 'microsoftgame.config') {
      gdkComponentsSet.add('MicrosoftGame.config (Manifiesto GDK)');
      if (file.adaptedConfigText) {
        adaptableSet.add('Manifiesto MicrosoftGame.config (TargetDeviceFamily -> Windows.Desktop)');
      }
    }

    for (const imp of file.imports) {
      if (imp.classification === 'gdk_shared') {
        gdkComponentsSet.add(imp.library);
        adaptableSet.add(`${imp.library} (Runtime GDK disponible también en Windows PC)`);
      } else if (imp.classification === 'directx_console' || imp.classification === 'xbox_console_only') {
        xboxExclusiveSet.add(imp.library);
        sourceComponentsSet.add(`Llamadas a ${imp.library} (requieren reimplementación en código fuente)`);
        imp.functions.forEach((fn) => nonAutoTranslatableSet.add(`${imp.library}!${fn}`));
      } else if (imp.classification === 'win32_standard') {
        systemDepsSet.add(imp.library);
      }
    }

    const lower = file.name.toLowerCase();
    if (
      file.format === 'ASSET' ||
      lower.endsWith('.pak') ||
      lower.endsWith('.utoc') ||
      lower.endsWith('.ucas') ||
      lower.endsWith('.wem') ||
      lower.endsWith('.bank') ||
      lower.endsWith('.dds') ||
      lower.endsWith('.xma')
    ) {
      associatedResources.push(file.relativePath);
      if (lower.endsWith('.xma') || lower.endsWith('.xwb') || lower.endsWith('.wem') || lower.endsWith('.bank')) {
        resourcesToConvertSet.add(`${file.name} (Audio consola -> PCM / WASAPI)`);
      } else if (lower.endsWith('.dds') || lower.endsWith('.xpr')) {
        resourcesToConvertSet.add(`${file.name} (Textura GPU / Posible compresión BCPack)`);
      } else if (lower.endsWith('.pak') || lower.endsWith('.ucas') || lower.endsWith('.utoc')) {
        resourcesToConvertSet.add(`${file.name} (Contenedor empaquetado del motor; verificar descompresión por hardware)`);
      }
    }
  }

  // Architecture detection from real binaries
  const peBinary = files.find((f) => f.format === 'PE32+' || f.format === 'PE32');
  const xvdFile = files.find((f) => f.format === 'XVD');
  const malformedFiles = files.filter((f) => f.isMalformed);

  const architecture = peBinary
    ? peBinary.architecture
    : xvdFile
    ? xvdFile.architecture
    : files[0]?.architecture ?? 'Desconocida';

  if (gdkComponentsSet.size > 0 || xboxExclusiveSet.size > 0) {
    systemDepsSet.add('DirectX 12 Agility SDK / Windows 10-11 x64');
    systemDepsSet.add('Microsoft Gaming Runtime Services (GDK PC)');
  }

  // Honest technical limitations
  if (xvdFile) {
    technicalLimitations.push(
      xvdFile.isEncryptedOrSigned
        ? 'El archivo XVD está cifrado con claves de consola: su contenido ejecutable interno no puede leerse ni traducirse directamente.'
        : 'El contenedor XVD empaqueta particiones virtuales; cambiar archivos XML externos no desencripta ni recompila un paquete comercial.'
    );
  }
  if (xboxExclusiveSet.size > 0) {
    technicalLimitations.push(
      `Las bibliotecas exclusivas de consola (${Array.from(xboxExclusiveSet).join(', ')}) utilizan memoria física unificada, colas monolíticas DX12_XS o descompresión por hardware ausentes en drivers estándar de Windows.`
    );
  }
  technicalLimitations.push(
    'Modificar MicrosoftGame.config (por ejemplo TargetDeviceFamily="Windows.Desktop") NO convierte un paquete comercial de Xbox One o Series X|S en un ejecutable válido para PC.'
  );
  if (!peBinary && !xvdFile && malformedFiles.length === 0) {
    technicalLimitations.push('Falta un ejecutable PE x64 o contenedor XVD en el conjunto cargado para completar la evaluación binaria.');
  }

  // Determine overall package compatibility category honestly
  let category: CompatibilityCategory = 'Información insuficiente';
  const hasDesktopReg = Boolean(metadataSummary['DesktopRegistration GDK']);
  const canPrepareGdkDesktopRoute = Boolean(peBinary && !peBinary.isMalformed && !xvdFile?.isEncryptedOrSigned);

  if (malformedFiles.length > 0 && !peBinary && !xvdFile) {
    category = 'No compatible';
  } else if (xvdFile && xvdFile.isEncryptedOrSigned && !peBinary) {
    category = 'No compatible';
  } else if (peBinary && xboxExclusiveSet.size === 0 && detectedGeneration === 'Windows PC (x86/x64)') {
    category = 'Compatible con Windows nativo';
  } else if (peBinary && xboxExclusiveSet.size > 0) {
    category = 'Adaptable mediante código fuente';
  } else if (peBinary && gdkComponentsSet.size > 0 && hasDesktopReg) {
    category = 'Compatible parcialmente';
  } else if (
    detectedGeneration === 'Xbox 360' ||
    detectedGeneration === 'Xbox Original'
  ) {
    category = 'Requiere emulación o un entorno compatible';
  } else if (files.some((f) => f.format === 'XML_CONFIG') && !peBinary && !xvdFile) {
    category = 'Información insuficiente';
  }

  if (canPrepareGdkDesktopRoute && adaptableSet.size === 0) {
    adaptableSet.add('Estructura x86_64 compatible a nivel de CPU (requiere código fuente para reemplazar APIs de consola)');
  }

  return {
    detectedGeneration,
    generationEvidence,
    architecture,
    formatsPresent,
    metadataSummary,
    gdkComponentsDetected: Array.from(gdkComponentsSet),
    xboxExclusiveApis: Array.from(xboxExclusiveSet),
    systemDependencies: Array.from(systemDepsSet),
    adaptableComponents: Array.from(adaptableSet),
    resourcesNeedingConversion: Array.from(resourcesToConvertSet),
    componentsNeedingSourceCode: Array.from(sourceComponentsSet),
    nonAutoTranslatableFunctions: Array.from(nonAutoTranslatableSet),
    associatedResources,
    technicalLimitations,
    category,
    canPrepareGdkDesktopRoute,
    isSyntheticSampleSet
  };
}
