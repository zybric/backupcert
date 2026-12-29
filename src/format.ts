import fs from 'node:fs';
import fsp from 'node:fs/promises';
import zlib from 'node:zlib';
import { BackupFormat, FormatOption } from './types.js';

const PGDMP_MAGIC = Buffer.from('PGDMP', 'ascii');
// POSIX ustar/PAX ("ustar\000") and GNU oldgnu ("ustar  \0") 8-byte tar magic at offset 257..264.
const POSIX_USTAR_MAGIC = Buffer.from([0x75, 0x73, 0x74, 0x61, 0x72, 0x00, 0x30, 0x30]);
const GNU_USTAR_MAGIC = Buffer.from([0x75, 0x73, 0x74, 0x61, 0x72, 0x20, 0x20, 0x00]);
const TOC_DAT_PREFIX = Buffer.from('toc.dat\0', 'ascii');
const HEADER_READ_BYTES = 4096;
export const MAX_GZIP_HEADER_BYTES = 128 * 1024;
export const MAX_GZIP_PREFLIGHT_MEMBERS = 64;
export const MAX_GZIP_PREFLIGHT_DEFLATE_BYTES = 64 * 1024;
const MAX_GZIP_PEEK_OUTPUT_BYTES = 64 * 1024;
const GZIP_PEEK_SLICE_BYTES = 512;
const GZIP_MIN_MAGIC_INSPECT_BYTES = 512;
const GZIP_TRAILER_BYTES = 8;

function parseTarOctalField(buf: Buffer, start: number, end: number): number | null {
  let i = start;
  while (i < end && buf[i] === 0x20) {
    i++;
  }
  let value = 0;
  let digitCount = 0;
  while (i < end) {
    const b = buf[i] ?? 0;
    if (b >= 0x30 && b <= 0x37) {
      value = value * 8 + (b - 0x30);
      digitCount++;
      i++;
      continue;
    }
    break;
  }
  if (digitCount === 0) {
    return null;
  }
  while (i < end) {
    const b = buf[i] ?? 0;
    if (b !== 0x00 && b !== 0x20) {
      return null;
    }
    i++;
  }
  return value;
}

/**
 * Verifies whether `header` begins with a real POSIX ustar/PAX, GNU tar, or
 * pg_dump tar (`toc.dat\0`) header, checking the full 8-byte magic at [257..264],
 * non-empty entry name, octal checksum syntax, and (when >= 512 bytes are present)
 * the 512-byte tar header checksum at [148..155].
 */
export function isTarArchiveHeader(header: Buffer): boolean {
  if (header.length >= 8 && header.subarray(0, 8).equals(TOC_DAT_PREFIX)) {
    return true;
  }
  if (header.length < 265) {
    return false;
  }
  const magic = header.subarray(257, 265);
  if (!magic.equals(POSIX_USTAR_MAGIC) && !magic.equals(GNU_USTAR_MAGIC)) {
    return false;
  }
  if ((header[0] ?? 0) === 0) {
    return false;
  }
  const expectedChecksum = parseTarOctalField(header, 148, 156);
  if (expectedChecksum === null) {
    return false;
  }
  if (header.length >= 512) {
    let unsignedSum = 0;
    let signedSum = 0;
    for (let i = 0; i < 512; i++) {
      const b = i >= 148 && i < 156 ? 0x20 : (header[i] ?? 0);
      unsignedSum += b;
      signedSum += b >= 128 ? b - 256 : b;
    }
    return expectedChecksum === unsignedSum || expectedChecksum === signedSum;
  }
  return true;
}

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
  if (isTarArchiveHeader(header)) {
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
  | { status: 'ok'; deflateOffset: number; headerLen: number }
  | { status: 'truncated' }
  | { status: 'too_large' }
  | { status: 'invalid'; reason: string };

/**
 * Parses an RFC 1952 gzip member header starting at `startOffset` (fixed 10-byte
 * prefix plus optional FEXTRA, FNAME, FCOMMENT, and FHCRC fields) within
 * `remainingHeaderBudget` so oversized or multi-member headers cannot bypass
 * payload magic-byte inspection.
 */
function parseGzipHeaderEnd(
  buf: Buffer,
  startOffset: number,
  remainingHeaderBudget: number,
): ParsedGzipHeader {
  if (remainingHeaderBudget < 10) {
    return { status: 'too_large' };
  }
  if (buf.length - startOffset < 10) {
    return { status: 'truncated' };
  }
  if (buf[startOffset] !== 0x1f || buf[startOffset + 1] !== 0x8b) {
    return { status: 'invalid', reason: 'missing gzip magic bytes' };
  }
  const cm = buf[startOffset + 2];
  if (cm !== 8) {
    return { status: 'invalid', reason: `unsupported compression method ${cm}` };
  }
  const flg = buf[startOffset + 3] ?? 0;
  if ((flg & 0xe0) !== 0) {
    return { status: 'invalid', reason: 'reserved gzip header flags are set' };
  }

  const maxOffset = startOffset + remainingHeaderBudget;
  let offset = startOffset + 10;

  // FEXTRA (bit 2 = 0x04): 2-byte little-endian XLEN followed by XLEN bytes
  if ((flg & 0x04) !== 0) {
    if (offset + 2 > maxOffset) {
      return { status: 'too_large' };
    }
    if (offset + 2 > buf.length) {
      return { status: 'truncated' };
    }
    const xlen = (buf[offset] ?? 0) | ((buf[offset + 1] ?? 0) << 8);
    offset += 2 + xlen;
    if (offset > maxOffset) {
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
      return buf.length >= maxOffset ? { status: 'too_large' } : { status: 'truncated' };
    }
    if (nulIdx + 1 > maxOffset) {
      return { status: 'too_large' };
    }
    offset = nulIdx + 1;
  }

  // FCOMMENT (bit 4 = 0x10): NUL-terminated file comment
  if ((flg & 0x10) !== 0) {
    const nulIdx = buf.indexOf(0, offset);
    if (nulIdx === -1) {
      return buf.length >= maxOffset ? { status: 'too_large' } : { status: 'truncated' };
    }
    if (nulIdx + 1 > maxOffset) {
      return { status: 'too_large' };
    }
    offset = nulIdx + 1;
  }

  // FHCRC (bit 1 = 0x02): 2-byte CRC16 of header
  if ((flg & 0x02) !== 0) {
    offset += 2;
    if (offset > maxOffset) {
      return { status: 'too_large' };
    }
    if (offset > buf.length) {
      return { status: 'truncated' };
    }
  }

  return { status: 'ok', deflateOffset: offset, headerLen: offset - startOffset };
}

/**
 * Safely peeks up to `maxOutputSlice` decompressed bytes from a raw DEFLATE stream
 * starting immediately after an RFC 1952 gzip header, with a strict output
 * memory bound (defending against gzip bombs).
 */
function peekGzipPayloadFromDeflate(
  deflateSlice: Buffer,
  maxOutputSlice = GZIP_PEEK_SLICE_BYTES,
  maxInputBytes = MAX_GZIP_PREFLIGHT_DEFLATE_BYTES,
): Buffer | null {
  const maxInput = Math.min(deflateSlice.length, maxInputBytes);
  if (maxInput < 1) {
    return null;
  }

  const tryDecompress = (len: number): { ok: true; data: Buffer } | { ok: false; tooLarge: boolean } => {
    try {
      const out = zlib.inflateRawSync(deflateSlice.subarray(0, len), {
        finishFlush: zlib.constants.Z_SYNC_FLUSH,
        maxOutputLength: MAX_GZIP_PEEK_OUTPUT_BYTES,
      });
      return { ok: true, data: out.subarray(0, maxOutputSlice) };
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

type GzipMembersInspection =
  | { status: 'ok'; payload: Buffer }
  | { status: 'need_more' }
  | { status: 'error'; error: UnsupportedBackupFormatError };

/**
 * Inspects one or more consecutive RFC 1952 gzip members in `buf` until up to
 * GZIP_PEEK_SLICE_BYTES (512 bytes) of concatenated decompressed payload are
 * collected, enforcing a shared MAX_GZIP_HEADER_BYTES cumulative header budget
 * and MAX_GZIP_PREFLIGHT_MEMBERS member cap.
 */
function inspectGzipMembers(buf: Buffer, allowNeedMore: boolean): GzipMembersInspection {
  let offset = 0;
  let cumulativeHeaderBytes = 0;
  let cumulativeDeflateBytes = 0;
  let memberCount = 0;
  const decompressedChunks: Buffer[] = [];
  let decompressedLen = 0;

  while (offset < buf.length && decompressedLen < GZIP_PEEK_SLICE_BYTES) {
    if (offset > 0) {
      if (offset + 1 >= buf.length) {
        if (buf[offset] === 0x1f && allowNeedMore) {
          return { status: 'need_more' };
        }
        break;
      }
      if (buf[offset] !== 0x1f || buf[offset + 1] !== 0x8b) {
        break;
      }
    }

    memberCount++;
    if (memberCount > MAX_GZIP_PREFLIGHT_MEMBERS) {
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          `Unsupported or malformed gzip backup: exceeded maximum of ${MAX_GZIP_PREFLIGHT_MEMBERS} concatenated gzip members during preflight inspection.`,
        ),
      };
    }

    const parsedHeader = parseGzipHeaderEnd(
      buf,
      offset,
      MAX_GZIP_HEADER_BYTES - cumulativeHeaderBytes,
    );
    if (parsedHeader.status === 'too_large') {
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          `Unsupported gzip backup: RFC 1952 header exceeds maximum allowed size of ${MAX_GZIP_HEADER_BYTES} bytes.`,
        ),
      };
    }
    if (parsedHeader.status === 'invalid') {
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          `Unsupported or malformed gzip header (${parsedHeader.reason}).`,
        ),
      };
    }
    if (parsedHeader.status === 'truncated') {
      if (allowNeedMore) {
        return { status: 'need_more' };
      }
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          'Unsupported or malformed gzip backup: truncated RFC 1952 header.',
        ),
      };
    }

    cumulativeHeaderBytes += parsedHeader.headerLen;
    const remainingDeflateBudget = MAX_GZIP_PREFLIGHT_DEFLATE_BYTES - cumulativeDeflateBytes;
    if (remainingDeflateBudget <= 0) {
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          `Unsupported or malformed gzip backup: exceeded maximum compressed preflight budget of ${MAX_GZIP_PREFLIGHT_DEFLATE_BYTES} bytes before payload magic bytes could be determined.`,
        ),
      };
    }

    const deflateOffset = parsedHeader.deflateOffset;
    const availableDeflate = buf.length - deflateOffset;
    if (availableDeflate <= 0) {
      if (allowNeedMore) {
        return { status: 'need_more' };
      }
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          'Unsupported or malformed gzip backup: truncated DEFLATE stream.',
        ),
      };
    }

    const inspectSliceLen = Math.min(availableDeflate, remainingDeflateBudget);
    const deflateSlice = buf.subarray(deflateOffset, deflateOffset + inspectSliceLen);

    let completeMember: { data: Buffer; consumed: number } | null = null;
    try {
      const res = zlib.inflateRawSync(deflateSlice, {
        info: true,
        maxOutputLength: MAX_GZIP_PEEK_OUTPUT_BYTES,
      }) as unknown as { buffer: Buffer; engine: zlib.InflateRaw };
      completeMember = { data: res.buffer, consumed: res.engine.bytesWritten };
    } catch {
      // Incomplete member, corrupt stream, or output exceeded MAX_GZIP_PEEK_OUTPUT_BYTES.
    }

    if (completeMember !== null) {
      cumulativeDeflateBytes += completeMember.consumed;
      if (completeMember.data.length > 0) {
        const needed = GZIP_PEEK_SLICE_BYTES - decompressedLen;
        const slice =
          completeMember.data.length > needed
            ? completeMember.data.subarray(0, needed)
            : completeMember.data;
        decompressedChunks.push(slice);
        decompressedLen += slice.length;
      }
      if (decompressedLen >= GZIP_PEEK_SLICE_BYTES) {
        break;
      }
      const nextOffset = deflateOffset + completeMember.consumed + GZIP_TRAILER_BYTES;
      if (nextOffset >= buf.length) {
        if (allowNeedMore) {
          return { status: 'need_more' };
        }
        break;
      }
      offset = nextOffset;
      continue;
    }

    const needed = GZIP_PEEK_SLICE_BYTES - decompressedLen;
    const peek = peekGzipPayloadFromDeflate(deflateSlice, needed, remainingDeflateBudget);
    const combinedPeekLen = decompressedLen + (peek?.length ?? 0);

    // Fail early if leading decompressed bytes already reveal an unsupported archive format.
    if (peek && peek.length > 0) {
      try {
        assertSupportedDecompressedGzipPayload(
          Buffer.concat([...decompressedChunks, peek], combinedPeekLen),
        );
      } catch (err) {
        if (err instanceof UnsupportedBackupFormatError) {
          return { status: 'error', error: err };
        }
        throw err;
      }
    }

    if (peek && peek.length > 0 && combinedPeekLen >= GZIP_MIN_MAGIC_INSPECT_BYTES) {
      decompressedChunks.push(peek);
      decompressedLen = combinedPeekLen;
      break;
    }

    if (allowNeedMore && availableDeflate < remainingDeflateBudget) {
      return { status: 'need_more' };
    }

    if (availableDeflate >= remainingDeflateBudget) {
      return {
        status: 'error',
        error: new UnsupportedBackupFormatError(
          `Unsupported or malformed gzip backup: unable to determine payload format within bounded compressed preflight budget of ${MAX_GZIP_PREFLIGHT_DEFLATE_BYTES} bytes.`,
        ),
      };
    }

    if (peek && peek.length > 0) {
      decompressedChunks.push(peek);
      decompressedLen = combinedPeekLen;
      break;
    }

    return {
      status: 'error',
      error: new UnsupportedBackupFormatError(
        'Unsupported or malformed gzip backup: unable to decompress leading payload magic bytes.',
      ),
    };
  }

  return { status: 'ok', payload: Buffer.concat(decompressedChunks, decompressedLen) };
}

/**
 * Pure format detection from the leading bytes (including variable-length and
 * multi-member RFC 1952 gzip headers up to MAX_GZIP_HEADER_BYTES) and file path extension.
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
      throw new UnsupportedBackupFormatError(
        'Unsupported or malformed gzip backup: truncated RFC 1952 header.',
      );
    }
    const inspected = inspectGzipMembers(header, false);
    if (inspected.status === 'error') {
      throw inspected.error;
    }
    if (inspected.status === 'ok' && inspected.payload.length > 0) {
      assertSupportedDecompressedGzipPayload(inspected.payload);
    }
    return 'plain-gz';
  }

  // 3. POSIX/GNU tar archive (8-byte magic + 512-byte header checksum) or pg_dump tar ("toc.dat\0")
  if (isTarArchiveHeader(header)) {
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

    const initialAtEof = initialRead < HEADER_READ_BYTES;
    const initialInspected = inspectGzipMembers(initial, !initialAtEof);
    if (initialInspected.status === 'error') {
      throw initialInspected.error;
    }
    if (initialInspected.status === 'ok') {
      if (initialInspected.payload.length > 0) {
        assertSupportedDecompressedGzipPayload(initialInspected.payload);
      }
      return 'plain-gz';
    }

    // Header, empty-block padding, or multi-member stream spans past the initial read;
    // read bounded additional chunks up to MAX_GZIP_HEADER_BYTES + MAX_GZIP_PREFLIGHT_DEFLATE_BYTES + 16 KiB.
    const maxTotalBytes = MAX_GZIP_HEADER_BYTES + MAX_GZIP_PREFLIGHT_DEFLATE_BYTES + 16 * 1024;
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

      const atEof = bytesRead < chunkLen;
      const combined = Buffer.concat(chunks, totalRead);
      const inspected = inspectGzipMembers(combined, !atEof && totalRead < maxTotalBytes);
      if (inspected.status === 'error') {
        throw inspected.error;
      }
      if (inspected.status === 'ok') {
        if (inspected.payload.length > 0) {
          assertSupportedDecompressedGzipPayload(inspected.payload);
        }
        return 'plain-gz';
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
