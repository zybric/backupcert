import fs from 'node:fs';
import fsp from 'node:fs/promises';
import zlib from 'node:zlib';
import { BackupFormat, FormatOption } from './types.js';

const PGDMP_MAGIC = Buffer.from('PGDMP', 'ascii');
const USTAR_MAGIC = Buffer.from('ustar', 'ascii');
const TOC_DAT_PREFIX = Buffer.from('toc.dat\0', 'ascii');
const HEADER_READ_BYTES = 4096;
export const MAX_GZIP_HEADER_BYTES = 128 * 1024;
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

type ParsedGzipHeader =
  | { status: 'ok'; deflateOffset: number }
  | { status: 'truncated' }
  | { status: 'too_large' }
  | { status: 'invalid'; reason: string };

/**
 * Parses an RFC 1952 gzip member header (fixed 10-byte prefix plus optional
 * FEXTRA, FNAME, FCOMMENT, and FHCRC fields) up to MAX_GZIP_HEADER_BYTES so
 * oversized headers cannot bypass payload magic-byte inspection.
 */
function parseGzipHeaderEnd(buf: Buffer): ParsedGzipHeader {
  if (buf.length < 10) {
    return { status: 'truncated' };
  }
  if (buf[0] !== 0x1f || buf[1] !== 0x8b) {
    return { status: 'invalid', reason: 'missing gzip magic bytes' };
  }
  const cm = buf[2];
  if (cm !== 8) {
    return { status: 'invalid', reason: `unsupported compression method ${cm}` };
  }
  const flg = buf[3] ?? 0;
  if ((flg & 0xe0) !== 0) {
    return { status: 'invalid', reason: 'reserved gzip header flags are set' };
  }

  let offset = 10;

  // FEXTRA (bit 2 = 0x04): 2-byte little-endian XLEN followed by XLEN bytes
  if ((flg & 0x04) !== 0) {
    if (offset + 2 > buf.length) {
      return { status: 'truncated' };
    }
    const xlen = (buf[offset] ?? 0) | ((buf[offset + 1] ?? 0) << 8);
    offset += 2 + xlen;
    if (offset > MAX_GZIP_HEADER_BYTES) {
      return { status: 'too_large' };
    }
    if (offset > buf.length) {
      return { status: 'truncated' };
    }
  }

  // FNAME (bit 3 = 0x08): NUL-terminated original filename
  if ((flg & 0x08) !== 0) {
    const nulIdx = buf.indexOf(0, offset);
    if (nulIdx === -1) {
      return buf.length >= MAX_GZIP_HEADER_BYTES ? { status: 'too_large' } : { status: 'truncated' };
    }
    if (nulIdx + 1 > MAX_GZIP_HEADER_BYTES) {
      return { status: 'too_large' };
    }
    offset = nulIdx + 1;
  }

  // FCOMMENT (bit 4 = 0x10): NUL-terminated file comment
  if ((flg & 0x10) !== 0) {
    const nulIdx = buf.indexOf(0, offset);
    if (nulIdx === -1) {
      return buf.length >= MAX_GZIP_HEADER_BYTES ? { status: 'too_large' } : { status: 'truncated' };
    }
    if (nulIdx + 1 > MAX_GZIP_HEADER_BYTES) {
      return { status: 'too_large' };
    }
    offset = nulIdx + 1;
  }

  // FHCRC (bit 1 = 0x02): 2-byte CRC16 of header
  if ((flg & 0x02) !== 0) {
    offset += 2;
    if (offset > MAX_GZIP_HEADER_BYTES) {
      return { status: 'too_large' };
    }
    if (offset > buf.length) {
      return { status: 'truncated' };
    }
  }

  return { status: 'ok', deflateOffset: offset };
}

/**
 * Safely peeks up to the first 512 decompressed bytes from a raw DEFLATE stream
 * starting immediately after the RFC 1952 gzip header, with a strict output
 * memory bound (defending against gzip bombs).
 */
function peekGzipPayloadFromDeflate(deflateSlice: Buffer): Buffer | null {
  const maxInput = Math.min(deflateSlice.length, HEADER_READ_BYTES);
  if (maxInput < 1) {
    return null;
  }

  const tryDecompress = (len: number): { ok: true; data: Buffer } | { ok: false; tooLarge: boolean } => {
    try {
      const out = zlib.inflateRawSync(deflateSlice.subarray(0, len), {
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
  let lo = 1;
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
 * Pure format detection from the leading bytes (including variable-length RFC 1952
 * gzip headers up to MAX_GZIP_HEADER_BYTES) and file path extension.
 */
export function detectFormatFromBuffer(header: Buffer, filePath: string): BackupFormat {
  // 1. PostgreSQL custom format: magic bytes "PGDMP"
  if (header.length >= 5 && header.subarray(0, 5).equals(PGDMP_MAGIC)) {
    return 'custom';
  }

  // 2. Gzip stream: magic bytes 0x1f 0x8b
  if (header.length >= 2 && header[0] === 0x1f && header[1] === 0x8b) {
    assertSupportedGzipExtension(filePath);
    if (header.length < 10) {
      return 'plain-gz';
    }
    const parsedHeader = parseGzipHeaderEnd(header);
    if (parsedHeader.status === 'too_large') {
      throw new UnsupportedBackupFormatError(
        `Unsupported gzip backup: RFC 1952 header exceeds maximum allowed size of ${MAX_GZIP_HEADER_BYTES} bytes.`,
      );
    }
    if (parsedHeader.status === 'invalid') {
      throw new UnsupportedBackupFormatError(
        `Unsupported or malformed gzip header (${parsedHeader.reason}).`,
      );
    }
    if (parsedHeader.status === 'truncated') {
      throw new UnsupportedBackupFormatError(
        'Unsupported or malformed gzip backup: truncated RFC 1952 header.',
      );
    }
    const deflateSlice = header.subarray(
      parsedHeader.deflateOffset,
      parsedHeader.deflateOffset + HEADER_READ_BYTES,
    );
    const decompressed = peekGzipPayloadFromDeflate(deflateSlice);
    if (decompressed && decompressed.length > 0) {
      assertSupportedDecompressedGzipPayload(decompressed);
    }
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
  const initialBuf = Buffer.alloc(HEADER_READ_BYTES);
  const { bytesRead: initialRead } = await fh.read(initialBuf, 0, HEADER_READ_BYTES, 0);
  const initial = initialBuf.subarray(0, initialRead);

  if (initialRead >= 2 && initial[0] === 0x1f && initial[1] === 0x8b) {
    assertSupportedGzipExtension(filePath);
    if (initialRead < 10) {
      throw new UnsupportedBackupFormatError(
        'Unsupported or malformed gzip backup: truncated RFC 1952 header.',
      );
    }

    const initialHeader = parseGzipHeaderEnd(initial);
    if (
      initialHeader.status === 'too_large' ||
      initialHeader.status === 'invalid' ||
      (initialHeader.status === 'ok' && initialHeader.deflateOffset + HEADER_READ_BYTES <= initialRead)
    ) {
      return detectFormatFromBuffer(initial, filePath);
    }

    // Gzip header spans past the initial read or leaves fewer than HEADER_READ_BYTES of
    // compressed payload; read up to MAX_GZIP_HEADER_BYTES + HEADER_READ_BYTES total.
    const maxTotalBytes = MAX_GZIP_HEADER_BYTES + HEADER_READ_BYTES;
    const chunks: Buffer[] = [initial];
    let totalRead = initialRead;
    while (totalRead < maxTotalBytes) {
      const remaining = maxTotalBytes - totalRead;
      const chunkLen = Math.min(16 * 1024, remaining);
      const chunk = Buffer.allocUnsafe(chunkLen);
      const { bytesRead } = await fh.read(chunk, 0, chunkLen, totalRead);
      if (bytesRead === 0) {
        break;
      }
      chunks.push(chunk.subarray(0, bytesRead));
      totalRead += bytesRead;

      const combined = Buffer.concat(chunks, totalRead);
      const parsed = parseGzipHeaderEnd(combined);
      if (parsed.status === 'too_large' || parsed.status === 'invalid') {
        return detectFormatFromBuffer(combined, filePath);
      }
      if (parsed.status === 'ok' && parsed.deflateOffset + HEADER_READ_BYTES <= totalRead) {
        return detectFormatFromBuffer(combined, filePath);
      }
    }

    return detectFormatFromBuffer(Buffer.concat(chunks, totalRead), filePath);
  }

  return detectFormatFromBuffer(initial, filePath);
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
