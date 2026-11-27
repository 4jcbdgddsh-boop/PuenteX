import { InferenceNote, ProvenFact, ValidationIssue, XboxGeneration } from '../types/puentex';

export interface ConfigAnalysisOutput {
  isMalformed: boolean;
  generation: XboxGeneration;
  generationEvidence: string[];
  provenFacts: ProvenFact[];
  inferences: InferenceNote[];
  validationIssues: ValidationIssue[];
  rawText: string;
  adaptedText?: string;
}

export function analyzeConfigFile(rawText: string, fileName: string): ConfigAnalysisOutput {
  const provenFacts: ProvenFact[] = [];
  const inferences: InferenceNote[] = [];
  const validationIssues: ValidationIssue[] = [];
  const generationEvidence: string[] = [];
  const lower = fileName.toLowerCase();

  const trimmed = rawText.trim();
  if (!trimmed) {
    validationIssues.push({
      severity: 'error',
      code: 'CONFIG_EMPTY',
      message: 'El archivo de configuración está vacío.'
    });
    return {
      isMalformed: true,
      generation: 'Desconocido',
      generationEvidence,
      provenFacts,
      inferences,
      validationIssues,
      rawText
    };
  }

  const isXml = lower.endsWith('.config') || lower.endsWith('.xml') || trimmed.startsWith('<');
  if (isXml) {
    const hasClosingTag = trimmed.includes('</') || trimmed.includes('/>');
    if (!trimmed.startsWith('<') || !hasClosingTag) {
      validationIssues.push({
        severity: 'error',
        code: 'XML_MALFORMED',
        message: 'El archivo XML/config no tiene una estructura de etiquetas válida.'
      });
      return {
        isMalformed: true,
        generation: 'Desconocido',
        generationEvidence,
        provenFacts,
        inferences,
        validationIssues,
        rawText
      };
    }

    const configVersion = rawText.match(/<Game[^>]*configVersion="([^"]+)"/i)?.[1];
    const identityName = rawText.match(/Identity[^>]*Name="([^"]+)"/i)?.[1];
    const publisher = rawText.match(/Identity[^>]*Publisher="([^"]+)"/i)?.[1];
    const version = rawText.match(/Identity[^>]*Version="([^"]+)"/i)?.[1];
    const displayName =
      rawText.match(/DefaultDisplayName="([^"]+)"/i)?.[1] ??
      rawText.match(/<DisplayName>([^<]+)<\/DisplayName>/i)?.[1];
    const exeName = rawText.match(/Executable[^>]*Name="([^"]+)"/i)?.[1];
    const targetFamily =
      rawText.match(/TargetDeviceFamily[^>]*Name="([^"]+)"/i)?.[1] ??
      rawText.match(/TargetDeviceFamily="([^"]+)"/i)?.[1];
    const consoleVariant =
      rawText.match(/(?:ConsoleType|DeviceModel|TargetHardware|XboxDevice)="([^"]+)"/i)?.[1] ??
      rawText.match(/<(?:ConsoleType|TargetHardware)>([^<]+)<\//i)?.[1];
    const storeId = rawText.match(/StoreId>([^<]+)</i)?.[1];
    const desktopReg = /<DesktopRegistration/i.test(rawText);
    const virtualMachine = rawText.match(/<VirtualMachine[^>]*>/i)?.[0];

    if (configVersion) provenFacts.push({ label: 'GDK configVersion', value: configVersion });
    if (identityName) provenFacts.push({ label: 'Identidad del paquete', value: identityName });
    if (publisher) provenFacts.push({ label: 'Publicador', value: publisher });
    if (version) provenFacts.push({ label: 'Versión', value: version });
    if (displayName) provenFacts.push({ label: 'Título visible', value: displayName });
    if (exeName) provenFacts.push({ label: 'Ejecutable principal declarado', value: exeName });
    if (targetFamily) provenFacts.push({ label: 'TargetDeviceFamily', value: targetFamily });
    if (consoleVariant) provenFacts.push({ label: 'Variante de consola declarada', value: consoleVariant });
    if (storeId) provenFacts.push({ label: 'StoreId', value: storeId });
    if (desktopReg) provenFacts.push({ label: 'DesktopRegistration GDK', value: 'Declarado en manifiesto' });
    if (virtualMachine) provenFacts.push({ label: 'Configuración VirtualMachine', value: 'Presente (GDK)' });

    if (lower === 'microsoftgame.config' && (!identityName || !exeName)) {
      validationIssues.push({
        severity: 'advertencia',
        code: 'GDK_CONFIG_INCOMPLETE',
        message: 'MicrosoftGame.config válido en XML, pero faltan nodos estándar Identity o ExecutableList.'
      });
    }

    let generation: XboxGeneration = 'Recurso / Datos';
    const combinedEvidenceStr = `${targetFamily ?? ''} ${consoleVariant ?? ''} ${rawText}`;

    if (/Anaconda|Xbox\.SeriesX|XboxSeriesX|Series X/i.test(combinedEvidenceStr)) {
      generation = 'Xbox Series X';
      generationEvidence.push(
        `Metadato en ${fileName}: variante '${consoleVariant || targetFamily || 'Anaconda/Series X'}'`
      );
    } else if (/Lockhart|Xbox\.SeriesS|XboxSeriesS|Series S/i.test(combinedEvidenceStr)) {
      generation = 'Xbox Series S';
      generationEvidence.push(
        `Metadato en ${fileName}: variante '${consoleVariant || targetFamily || 'Lockhart/Series S'}'`
      );
    } else if (targetFamily && /Xbox\.Scarlett|Scarlett/i.test(targetFamily)) {
      generation = 'Xbox Series X|S';
      generationEvidence.push(`TargetDeviceFamily='${targetFamily}' en ${fileName}`);
    } else if (targetFamily && /Xbox\.Durango|Durango|XboxOne/i.test(targetFamily)) {
      generation = 'Xbox One';
      generationEvidence.push(`TargetDeviceFamily='${targetFamily}' en ${fileName}`);
    } else if (exeName && exeName.toLowerCase().endsWith('.xex')) {
      generation = 'Xbox 360';
      generationEvidence.push(`Ejecutable declarado '${exeName}' (.xex)`);
    } else if (exeName && exeName.toLowerCase().endsWith('.xbe')) {
      generation = 'Xbox Original';
      generationEvidence.push(`Ejecutable declarado '${exeName}' (.xbe)`);
    } else if (targetFamily && /Windows\.Desktop/i.test(targetFamily)) {
      generation = 'Windows PC (x86/x64)';
      generationEvidence.push(`TargetDeviceFamily='Windows.Desktop' en ${fileName}`);
    }

    let adaptedText: string | undefined;
    if (/Xbox\.Durango|Xbox\.Scarlett|Windows\.Xbox|Xbox\.SeriesX|Xbox\.SeriesS/i.test(rawText)) {
      adaptedText = rawText
        .replace(/Xbox\.Durango/gi, 'Windows.Desktop')
        .replace(/Xbox\.Scarlett/gi, 'Windows.Desktop')
        .replace(/Xbox\.SeriesX/gi, 'Windows.Desktop')
        .replace(/Xbox\.SeriesS/gi, 'Windows.Desktop')
        .replace(/Windows\.Xbox/gi, 'Windows.Desktop');
      inferences.push({
        claim: 'El manifiesto restringe la plataforma de destino a familias de consola Xbox; cambiar el XML por sí solo NO convierte el binario compilado.',
        basis: `Atributo TargetDeviceFamily='${targetFamily ?? 'Xbox'}'.`,
        confidence: 'alta'
      });
    }

    return {
      isMalformed: false,
      generation,
      generationEvidence,
      provenFacts,
      inferences,
      validationIssues,
      rawText,
      adaptedText
    };
  }

  provenFacts.push({ label: 'Formato', value: 'Archivo de configuración INI / Texto' });
  return {
    isMalformed: false,
    generation: 'Recurso / Datos',
    generationEvidence,
    provenFacts,
    inferences,
    validationIssues,
    rawText
  };
}
