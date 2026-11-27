import { InferenceNote, ProvenFact, ValidationIssue, XboxGeneration } from '../types/puentex';
import { SafeBinaryReader, formatBytes, formatHex32 } from './binaryReader';

export interface ContainerAnalysisOutput {
  format: 'XVD' | 'ISO' | 'MALFORMED';
  generation: XboxGeneration;
  generationEvidence: string[];
  isMalformed: boolean;
  isEncryptedOrSigned: boolean;
  architecture: string;
  provenFacts: ProvenFact[];
  inferences: InferenceNote[];
  validationIssues: ValidationIssue[];
}

function formatGuid(bytes: Uint8Array, offset: number): string {
  if (offset + 16 > bytes.length) return 'N/A';
  const hex = (start: number, len: number) =>
    Array.from(bytes.slice(offset + start, offset + start + len))
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join('');
  return `${hex(0, 4)}-${hex(4, 2)}-${hex(6, 2)}-${hex(8, 2)}-${hex(10, 6)}`;
}

export function analyzeContainer(reader: SafeBinaryReader, fileName: string): ContainerAnalysisOutput {
  const lower = fileName.toLowerCase();
  const provenFacts: ProvenFact[] = [];
  const inferences: InferenceNote[] = [];
  const validationIssues: ValidationIssue[] = [];
  const generationEvidence: string[] = [];

  // 1. XVD / XVC / MSIXVC container inspection (never assumes all XVDs have identical layout)
  if (lower.endsWith('.xvd') || lower.endsWith('.xvc') || lower.endsWith('.msixvc')) {
    if (!reader.hasRange(0x200, 16)) {
      validationIssues.push({
        severity: 'error',
        code: 'XVD_TRUNCATED',
        message: 'El archivo XVD es incompleto (< 528 bytes) para alojar la cabecera principal en 0x200.'
      });
      return {
        format: 'MALFORMED',
        generation: 'Desconocido',
        generationEvidence,
        isMalformed: true,
        isEncryptedOrSigned: false,
        architecture: 'Contenedor XVD truncado',
        provenFacts,
        inferences,
        validationIssues
      };
    }

    const sig = reader.readAscii(0x200, 8);
    if (sig !== 'msft-xvd') {
      validationIssues.push({
        severity: 'error',
        code: 'XVD_INVALID_SIGNATURE',
        message: `No se encontró la firma 'msft-xvd' en el desplazamiento 0x200 (encontrado '${sig || 'vacío'}').`
      });
      return {
        format: 'MALFORMED',
        generation: 'Desconocido',
        generationEvidence,
        isMalformed: true,
        isEncryptedOrSigned: false,
        architecture: 'Contenedor XVD inválido o dañado',
        provenFacts,
        inferences,
        validationIssues
      };
    }

    const volumeFlags = reader.readUint32LE(0x208) ?? 0;
    const formatVersion = reader.readUint32LE(0x20c) ?? 0;
    const contentId = reader.hasRange(0x220, 16) ? formatGuid(reader.bytes, 0x220) : 'No disponible';
    const userDataLen = reader.readUint32LE(0x264) ?? 0;
    const embeddedXvdLen = reader.readUint32LE(0x268) ?? 0;
    const isEncrypted = (volumeFlags & 0x04) === 0;

    provenFacts.push({ label: 'Firma de disco virtual', value: 'msft-xvd', offsetHex: '0x00000200' });
    provenFacts.push({ label: 'Versión de formato XVD', value: `${formatVersion}`, offsetHex: '0x0000020C' });
    provenFacts.push({ label: 'VolumeFlags', value: `${formatHex32(volumeFlags)} (${isEncrypted ? 'Cifrado activo' : 'Bit sin cifrado 0x04'})`, offsetHex: '0x00000208' });
    provenFacts.push({ label: 'ContentID (GUID)', value: contentId, offsetHex: '0x00000220' });
    provenFacts.push({ label: 'UserDataLength / EmbeddedXVD', value: `${userDataLen} B / ${embeddedXvdLen} B`, offsetHex: '0x00000264' });
    provenFacts.push({ label: 'Tamaño de archivo', value: formatBytes(reader.totalSize) });

    if (userDataLen > reader.totalSize || embeddedXvdLen > reader.totalSize) {
      validationIssues.push({
        severity: 'advertencia',
        code: 'XVD_LENGTH_MISMATCH',
        message: 'Las longitudes internas declaradas en la cabecera XVD superan el tamaño del archivo disponible.'
      });
    }

    if (isEncrypted) {
      validationIssues.push({
        severity: 'advertencia',
        code: 'XVD_ENCRYPTED_PAYLOAD',
        message: 'El contenedor XVD indica cifrado de consola; el sistema de archivos interno y los ejecutables no son legibles sin descifrado autorizado.'
      });
    }

    // Inspect printable metadata strings if unencrypted or in header metadata area
    const strings = reader.extractPrintableStrings(5, 64);
    const hasScarlett = strings.some((s) => /Scarlett|Xbox\.Scarlett|SeriesX|SeriesS|Anaconda|Lockhart/i.test(s));
    const hasSeriesX = strings.some((s) => /Anaconda|Xbox\.SeriesX|SeriesX/i.test(s));
    const hasSeriesS = strings.some((s) => /Lockhart|Xbox\.SeriesS|SeriesS/i.test(s));
    const hasDurango = strings.some((s) => /Durango|Xbox\.Durango|XboxOne/i.test(s));

    let generation: XboxGeneration = 'Xbox One';
    if (hasSeriesX) {
      generation = 'Xbox Series X';
      generationEvidence.push('Cabecera XVD (msft-xvd) con metadatos de destino Anaconda / Xbox Series X');
    } else if (hasSeriesS) {
      generation = 'Xbox Series S';
      generationEvidence.push('Cabecera XVD (msft-xvd) con metadatos de destino Lockhart / Xbox Series S');
    } else if (hasScarlett || formatVersion >= 3) {
      generation = 'Xbox Series X|S';
      generationEvidence.push(
        hasScarlett
          ? 'Cabecera XVD (msft-xvd) con metadatos Xbox.Scarlett'
          : `Cabecera XVD v${formatVersion} (formato moderno Gen9 / GDK)`
      );
    } else if (hasDurango || formatVersion === 1) {
      generation = 'Xbox One';
      generationEvidence.push(`Cabecera XVD v${formatVersion} (formato Gen8 Xbox One / Durango)`);
    } else {
      generation = 'Xbox Series X|S';
      generationEvidence.push(`Cabecera XVD v${formatVersion} (plataforma Xbox One / Series)`);
    }

    inferences.push({
      claim: isEncrypted
        ? 'Contenedor XVD cifrado: imposible extraer o inspeccionar el binario x64 interno directamente.'
        : 'Contenedor XVD sin cifrado de volumen (bit 0x04 activo); requiere herramientas de montaje XVD para acceder a particiones internas.',
      basis: `VolumeFlags=${formatHex32(volumeFlags)}, FormatVersion=${formatVersion}.`,
      confidence: 'alta'
    });

    return {
      format: 'XVD',
      generation,
      generationEvidence,
      isMalformed: false,
      isEncryptedOrSigned: isEncrypted,
      architecture: 'x86_64 (Contenedor de Disco Virtual XVD)',
      provenFacts,
      inferences,
      validationIssues
    };
  }

  // 2. ISO / XGD
  const hasIso9660 = reader.hasRange(0x8001, 5) && reader.readAscii(0x8001, 5) === 'CD001';
  const hasXboxMedia =
    reader.hasRange(0x10000, 20) && reader.readAscii(0x10000, 20) === 'MICROSOFT*XBOX*MEDIA';

  if (hasXboxMedia) {
    provenFacts.push({ label: 'Firma de volumen XGD', value: 'MICROSOFT*XBOX*MEDIA', offsetHex: '0x00010000' });
    generationEvidence.push('Descriptor de volumen óptico MICROSOFT*XBOX*MEDIA en el sector 32 (0x10000)');
    inferences.push({
      claim: 'Imagen de disco óptico de Xbox Original / Xbox 360 (XGD).',
      basis: 'Descriptor de volumen Xbox en el sector 32.',
      confidence: 'alta'
    });
    return {
      format: 'ISO',
      generation: 'Xbox 360',
      generationEvidence,
      isMalformed: false,
      isEncryptedOrSigned: true,
      architecture: 'Imagen ISO XGD (Xbox Game Disc)',
      provenFacts,
      inferences,
      validationIssues
    };
  }

  if (hasIso9660) {
    provenFacts.push({ label: 'Firma ISO 9660', value: 'CD001', offsetHex: '0x00008001' });
    generationEvidence.push('Descriptor ISO 9660 estándar (CD001)');
    inferences.push({
      claim: 'Imagen ISO 9660 estándar; requiere extracción previa para inspeccionar .xbe o .xex internos.',
      basis: 'Descriptor primario ISO 9660 detectado en 0x8001.',
      confidence: 'alta'
    });
    return {
      format: 'ISO',
      generation: 'Desconocido',
      generationEvidence,
      isMalformed: false,
      isEncryptedOrSigned: false,
      architecture: 'Imagen ISO 9660',
      provenFacts,
      inferences,
      validationIssues
    };
  }

  validationIssues.push({
    severity: 'advertencia',
    code: 'ISO_NO_VOLUME_DESCRIPTOR',
    message: 'No se detectó descriptor ISO 9660 ni XGD en los sectores iniciales.'
  });

  return {
    format: 'ISO',
    generation: 'Desconocido',
    generationEvidence,
    isMalformed: reader.byteLength < 32768,
    isEncryptedOrSigned: false,
    architecture: 'Imagen de disco sin cabecera estándar',
    provenFacts,
    inferences,
    validationIssues
  };
}
