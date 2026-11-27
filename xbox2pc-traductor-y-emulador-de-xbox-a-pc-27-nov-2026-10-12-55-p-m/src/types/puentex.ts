export type XboxGeneration =
  | 'Xbox Original'
  | 'Xbox 360'
  | 'Xbox One'
  | 'Xbox Series X'
  | 'Xbox Series S'
  | 'Xbox Series X|S'
  | 'Windows PC (x86/x64)'
  | 'Recurso / Datos'
  | 'Desconocido';

export type BinaryFormat =
  | 'XBE'
  | 'XEX2'
  | 'XEX1'
  | 'PE32'
  | 'PE32+'
  | 'XVD'
  | 'ISO'
  | 'XML_CONFIG'
  | 'ASSET'
  | 'UNKNOWN'
  | 'MALFORMED';

export type CompatibilityCategory =
  | 'Compatible con Windows nativo'
  | 'Adaptable mediante código fuente'
  | 'Requiere emulación o un entorno compatible'
  | 'Compatible parcialmente'
  | 'No compatible'
  | 'Información insuficiente';

export interface ProvenFact {
  label: string;
  value: string;
  offsetHex?: string;
}

export interface InferenceNote {
  claim: string;
  basis: string;
  confidence: 'alta' | 'media' | 'baja';
}

export interface ImportEntry {
  library: string;
  functions: string[];
  classification: 'win32_standard' | 'xbox_console_only' | 'directx_console' | 'gdk_shared' | 'unknown';
}

export interface SectionInfo {
  name: string;
  virtualAddress: string;
  rawSize: number;
  rawOffset: string;
  flags: string;
}

export interface ValidationIssue {
  severity: 'error' | 'advertencia';
  code: string;
  message: string;
}

export interface CompatibilityAssessment {
  category: CompatibilityCategory;
  summary: string;
  technicalReasons: string[];
  missingDependencies: string[];
  functionsNeedingImplementation: string[];
  recommendedEmulator: 'Xenia' | 'Cxbx-Reloaded' | 'Ninguno (Nativo / Capa Win32)' | 'No disponible';
  canGenerateWin32ShimTemplate: boolean;
  canGenerateLaunchScript: boolean;
  viabilityExplanation: string;
}

export interface AnalyzedFileResult {
  id: string;
  name: string;
  relativePath: string;
  size: number;
  format: BinaryFormat;
  generation: XboxGeneration;
  generationEvidence: string[];
  architecture: string;
  endianness: 'Little-Endian' | 'Big-Endian' | 'N/A';
  magicHex: string;
  isEncryptedOrSigned: boolean;
  isMalformed: boolean;
  provenFacts: ProvenFact[];
  inferences: InferenceNote[];
  sections: SectionInfo[];
  imports: ImportEntry[];
  exports: string[];
  validationIssues: ValidationIssue[];
  hexPreview: string[];
  extractedStrings: string[];
  rawConfigText?: string;
  adaptedConfigText?: string;
  compatibility: CompatibilityAssessment;
}

export interface XboxSeriesDiagnosis {
  detectedGeneration: XboxGeneration;
  generationEvidence: string[];
  architecture: string;
  formatsPresent: BinaryFormat[];
  metadataSummary: Record<string, string>;
  gdkComponentsDetected: string[];
  xboxExclusiveApis: string[];
  systemDependencies: string[];
  adaptableComponents: string[];
  resourcesNeedingConversion: string[];
  componentsNeedingSourceCode: string[];
  nonAutoTranslatableFunctions: string[];
  associatedResources: string[];
  technicalLimitations: string[];
  category: CompatibilityCategory;
  canPrepareGdkDesktopRoute: boolean;
  isSyntheticSampleSet: boolean;
}

export interface EmulatorConfig {
  xeniaPath: string;
  xeniaBackend: 'vulkan' | 'd3d12';
  cxbxPath: string;
  cxbxVideoBackend: 'd3d9' | 'opengl';
  requireConfirmationBeforeLaunch: boolean;
}

export interface OperationLogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'ok' | 'aviso' | 'error';
  operation: string;
  detail: string;
}

export interface AnalysisHistoryEntry {
  id: string;
  timestamp: string;
  packageName: string;
  fileCount: number;
  totalBytes: number;
  primaryCategory: CompatibilityCategory;
  primaryGeneration: XboxGeneration;
  entryFile: string | null;
}

export interface PackageSummary {
  packageName: string;
  primaryGeneration: XboxGeneration;
  primaryCategory: CompatibilityCategory;
  entryFile: AnalyzedFileResult | null;
  totalFiles: number;
  totalBytes: number;
  malformedCount: number;
  allMissingDependencies: string[];
  allFunctionsToImplement: string[];
}
