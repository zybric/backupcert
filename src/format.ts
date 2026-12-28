import fs from 'node:fs';
import fsp from 'node:fs/promises';
import zlib from 'node:zlib';
import { BackupFormat, FormatOption } from './types.js';

const PGDMP_MAGIC = Buffer.from('PGDMP', 'ascii');
const USTAR_MAGIC = Buffer.from('ustar', 'ascii');
const TOC_DAT_PREFIX = Buffer.from('toc.dat\0', 'ascii');
const HEADER_READ_BYTES = 4096;
const MAX_GZIP_PEEK_OUTPUT_BYTES = 64 * 1024;
const GZIP_PEEK_SLICE_BYTES = 512;

export class UnsupportedBackupFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedBackupFormatError';
  }
}

/**
 * Validates that the leading decompressed bytes of a gzip stream are not an
 * unsupported binary or nested compressed archive (e.g. .dump.gz, .tar.gz, .sql.gz.gz).
 */
export function assertSupportedDecompressedGzipPayload(header: Buffer): void {
  if (header.length >= 5 && header.subarray(0, 5).equals(PGDMP_MAGIC)) {
    throw new UnsupportedBackupFormatError(
      'Unsupported compressed backup format: gzipped PostgreSQL custom dump (PGDMP). Decompress it first (e.g. gunzip) and pass the .dump file to backupcert verify.',
    );
  }
  if (header.length >= 2 && header[0] === 0x1f && header[1] === 0x8b) {
    throw new UnsupportedBackupFormatError(
      'Unsupported nested gzip archive (double-gzipped stream detected). Decompress the outer gzip layer before running backupcert verify.',
    );
  }
  if (
    (header.length >= 262 && header.subarray(257, 262).equals(USTAR_MAGIC)) ||
    (header.length >= 8 && header.subarray(0, 8).equals(TOC_DAT_PREFIX))
  ) {
    throw new UnsupportedBackupFormatError(
      'Unsupported compressed backup format: gzipped tar archive. Decompress it first (e.g. gunzip) and pass the .tar file to backupcert verify.',
    );
  }
}

function assertSupportedGzipExtension(filePath: string): void {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.dump.gz') || lower.endsWith('.pgdump.gz') || lower.endsWith('.backup.gz')) {
    throw new UnsupportedBackupFormatError(
      `Unsupported compressed custom dump extension "${filePath}". Decompress it first (e.g. gunzip) and pass the .dump file to backupcert verify.`,
    );
  }
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
    throw new UnsupportedBackupFormatError(
      `Unsupported compressed tar archive extension "${filePath}". Decompress it first (e.g. gunzip) and pass the .tar file to backupcert verify.`,
    );
  }
  if (lower.endsWith('.gz.gz')) {
    throw new UnsupportedBackupFormatError(
      `Unsupported double-gzipped archive extension "${filePath}". Decompress the outer gzip layer before running backupcert verify.`,
    );
  }
}

/**
 * Safely peeks up to the first 512 decompressed bytes of a gzip stream with a
 * strict output memory bound (defending against gzip bombs).
 */
function peekGzipHeader(compressed: Buffer): Buffer | null {
  const maxInput = Math.min(compressed.length, HEADER_READ_BYTES);
  if (maxInput < 10) {
    return null;
  }

  const tryDecompress = (len: number): { ok: true; data: Buffer } | { ok: false; tooLarge: boolean } => {
    try {
      const out = zlib.gunzipSync(compressed.subarray(0, len), {
        finishFlush: zlib.constants.Z_SYNC_FLUSH,
        maxOutputLength: MAX_GZIP_PEEK_OUTPUT_BYTES,
      });
      return { ok: true, data: out.subarray(0, GZIP_PEEK_SLICE_BYTES) };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      return { ok: false, tooLarge: code === 'ERR_BUFFER_TOO_LARGE' };
    }
  };

  const fullAttempt = tryDecompress(maxInput);
  if (fullAttempt.ok) {
    return fullAttempt.data;
  }
  if (!fullAttempt.tooLarge) {
    return null;
  }

  // Binary search for the largest compressed prefix whose output stays within MAX_GZIP_PEEK_OUTPUT_BYTES.
  let lo = 10;
  let hi = maxInput - 1;
  let best: Buffer | null = null;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const attempt = tryDecompress(mid);
    if (attempt.ok) {
      best = attempt.data;
      lo = mid + 1;
    } else if (attempt.tooLarge) {
      hi = mid - 1;
    } else {
      break;
    }
  }
  return best;
}

/**
 * Pure format detection from the leading bytes (up to 4096 bytes) and file path extension.
 */
export function detectFormatFromBuffer(header: Buffer, filePath: string): BackupFormat {
  // 1. PostgreSQL custom format: magic bytes "PGDMP"
  if (header.length >= 5 && header.subarray(0, 5).equals(PGDMP_MAGIC)) {
    return 'custom';
  }

  // 2. Gzip stream: magic bytes 0x1f 0x8b
  if (header.length >= 2 && header[0] === 0x1f && header[1] === 0x8b) {
    const decompressed = peekGzipHeader(header);
    if (decompressed && decompressed.length > 0) {
      assertSupportedDecompressedGzipPayload(decompressed);
    }
    assertSupportedGzipExtension(filePath);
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
  assertSupportedGzipExtension(filePath);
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
  const buffer = Buffer.alloc(HEADER_READ_BYTES);
  const { bytesRead } = await fh.read(buffer, 0, HEADER_READ_BYTES, 0);
  return detectFormatFromBuffer(buffer.subarray(0, bytesRead), filePath);
}

export async function detectBackupFormat(filePath: string): Promise<BackupFormat> {
  const preStats = await fsp.stat(filePath);
  if (!preStats.isFile()) {
    throw new Error(`Path is not a regular file: ${filePath}`);
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);
  const fh = await fsp.open(filePath, openFlags);
  try {
    const stats = await fh.stat();
    if (!stats.isFile()) {
      throw new Error(`Path is not a regular file: ${filePath}`);
    }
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
