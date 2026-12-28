import fsp from 'node:fs/promises';
import { BackupFormat, FormatOption } from './types.js';

const PGDMP_MAGIC = Buffer.from('PGDMP', 'ascii');
const USTAR_MAGIC = Buffer.from('ustar', 'ascii');
const TOC_DAT_PREFIX = Buffer.from('toc.dat\0', 'ascii');

/**
 * Pure format detection from the leading bytes (up to 512 bytes) and file path extension.
 */
export function detectFormatFromBuffer(header: Buffer, filePath: string): BackupFormat {
  // 1. PostgreSQL custom format: magic bytes "PGDMP"
  if (header.length >= 5 && header.subarray(0, 5).equals(PGDMP_MAGIC)) {
    return 'custom';
  }

  // 2. Gzip stream: magic bytes 0x1f 0x8b
  if (header.length >= 2 && header[0] === 0x1f && header[1] === 0x8b) {
    return 'plain-gz';
  }

  // 3. POSIX tar archive: "ustar" at offset 257, or pg_dump tar archive starting with "toc.dat\0"
  if (header.length >= 262 && header.subarray(257, 262).equals(USTAR_MAGIC)) {
    return 'tar';
  }
  if (header.length >= 8 && header.subarray(0, 8).equals(TOC_DAT_PREFIX)) {
    return 'tar';
  }

  // 4. Fallback to file extension
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.sql.gz') || lower.endsWith('.gz')) {
    return 'plain-gz';
  }
  if (lower.endsWith('.dump') || lower.endsWith('.pgdump') || lower.endsWith('.backup')) {
    return 'custom';
  }
  if (lower.endsWith('.tar')) {
    return 'tar';
  }
  if (lower.endsWith('.sql')) {
    return 'plain';
  }

  return 'plain';
}

export async function detectBackupFormatFromHandle(
  fh: fsp.FileHandle,
  filePath: string,
): Promise<BackupFormat> {
  const buffer = Buffer.alloc(512);
  const { bytesRead } = await fh.read(buffer, 0, 512, 0);
  return detectFormatFromBuffer(buffer.subarray(0, bytesRead), filePath);
}

export async function detectBackupFormat(filePath: string): Promise<BackupFormat> {
  const fh = await fsp.open(filePath, 'r');
  try {
    return await detectBackupFormatFromHandle(fh, filePath);
  } finally {
    await fh.close();
  }
}

export async function resolveBackupFormatFromHandle(
  fh: fsp.FileHandle,
  filePath: string,
  requested: FormatOption,
): Promise<{ detectedFormat: BackupFormat; formatUsed: BackupFormat }> {
  const detectedFormat = await detectBackupFormatFromHandle(fh, filePath);
  const formatUsed = requested === 'auto' ? detectedFormat : requested;
  return { detectedFormat, formatUsed };
}

export async function resolveBackupFormat(
  filePath: string,
  requested: FormatOption,
): Promise<{ detectedFormat: BackupFormat; formatUsed: BackupFormat }> {
  const detectedFormat = await detectBackupFormat(filePath);
  const formatUsed = requested === 'auto' ? detectedFormat : requested;
  return { detectedFormat, formatUsed };
}
