import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import zlib from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { sha256File } from '../../src/crypto.js';
import { streamHandleWithSha256 } from '../../src/docker.js';
import {
  assertSupportedDecompressedGzipPayload,
  createTarFrameValidatorTransform,
  detectBackupFormat,
  detectBackupFormatFromHandle,
  detectFormatFromBuffer,
  MAX_GZIP_HEADER_BYTES,
  MAX_GZIP_PREFLIGHT_DEFLATE_BYTES,
  MAX_GZIP_PREFLIGHT_MEMBERS,
  MAX_TAR_PAX_HEADER_BYTES,
  resolveBackupFormat,
  TarValidationError,
  UnsupportedBackupFormatError,
} from '../../src/format.js';

function buildValidTarHeader(
  name: string,
  options?: { gnu?: boolean; typeflag?: string },
): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 'ascii');
  header.write('0000644\0', 100, 'ascii');
  header.write('0000000\0', 108, 'ascii');
  header.write('0000000\0', 116, 'ascii');
  header.write('00000000000\0', 124, 'ascii');
  header.write('00000000000\0', 136, 'ascii');
  header.fill(0x20, 148, 156);
  header[156] = (options?.typeflag ?? '0').charCodeAt(0);
  if (options?.gnu) {
    header.write('ustar  \0', 257, 'ascii');
  } else {
    header.write('ustar\x0000', 257, 'ascii');
  }
  let sum = 0;
  for (let i = 0; i < 512; i++) {
    sum += header[i] ?? 0;
  }
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');
  return header;
}

function buildGzipWithHeaderFields(
  payload: Buffer,
  fields: { extra?: Buffer; fname?: string; fcomment?: string; fhcrc?: boolean },
): Buffer {
  const rawDeflate = zlib.deflateRawSync(payload);
  let flg = 0;
  const parts: Buffer[] = [];
  if (fields.extra) {
    flg |= 0x04;
    const xlenBuf = Buffer.alloc(2);
    xlenBuf.writeUInt16LE(fields.extra.length, 0);
    parts.push(xlenBuf, fields.extra);
  }
  if (fields.fname !== undefined) {
    flg |= 0x08;
    parts.push(Buffer.from(fields.fname, 'latin1'), Buffer.from([0x00]));
  }
  if (fields.fcomment !== undefined) {
    flg |= 0x10;
    parts.push(Buffer.from(fields.fcomment, 'latin1'), Buffer.from([0x00]));
  }
  const fixedHeader = Buffer.from([0x1f, 0x8b, 0x08, flg, 0, 0, 0, 0, 0, 0xff]);
  const headerPrefix = Buffer.concat([fixedHeader, ...parts]);
  const hcrcBuf = fields.fhcrc ? Buffer.from([0x00, 0x00]) : Buffer.alloc(0);
  if (fields.fhcrc) {
    headerPrefix[3] = (headerPrefix[3] ?? 0) | 0x02;
  }
  const trailer = Buffer.alloc(8, 0);
  return Buffer.concat([headerPrefix, hcrcBuf, rawDeflate, trailer]);
}

describe('detectFormatFromBuffer', () => {
  it('detects PostgreSQL custom format from PGDMP magic bytes', () => {
    const header = Buffer.from('PGDMP\x01\x0e\x00', 'binary');
    expect(detectFormatFromBuffer(header, 'backup.dump')).toBe('custom');
    // Magic bytes take priority over extension
    expect(detectFormatFromBuffer(header, 'misnamed.sql')).toBe('custom');
  });

  it('detects gzipped plain SQL from gzip magic bytes (1f 8b)', () => {
    const header = zlib.gzipSync(Buffer.from('SELECT 1;\n', 'utf8'));
    expect(detectFormatFromBuffer(header, 'backup.sql.gz')).toBe('plain-gz');
    expect(detectFormatFromBuffer(header, 'backup.bin')).toBe('plain-gz');
  });

  it('detects POSIX ustar tar format from offset 257 magic bytes and valid header checksum', () => {
    const header = buildValidTarHeader('toc.dat');
    expect(detectFormatFromBuffer(header, 'backup.tar')).toBe('tar');
    expect(detectFormatFromBuffer(header, 'archive.bin')).toBe('tar');
  });

  it('detects pg_dump tar archive starting with toc.dat prefix', () => {
    const header = Buffer.alloc(64, 0);
    header.write('toc.dat\0', 0, 'ascii');
    expect(detectFormatFromBuffer(header, 'backup.tar')).toBe('tar');
  });

  it('detects plain SQL text', () => {
    const header = Buffer.from('-- PostgreSQL database dump\nSET statement_timeout = 0;\n', 'utf8');
    expect(detectFormatFromBuffer(header, 'backup.sql')).toBe('plain');
  });

  it('falls back to file extension when magic bytes are absent', () => {
    const empty = Buffer.alloc(0);
    expect(detectFormatFromBuffer(empty, 'db.dump')).toBe('custom');
    expect(detectFormatFromBuffer(empty, 'db.tar')).toBe('tar');
    expect(detectFormatFromBuffer(empty, 'db.sql.gz')).toBe('plain-gz');
    expect(detectFormatFromBuffer(empty, 'db.sql')).toBe('plain');
  });

  it('rejects gzipped custom dumps, gzipped tar archives, and double-gzipped archives (BC-FZ-10)', () => {
    const gzSql = zlib.gzipSync(Buffer.from('-- PostgreSQL database dump\nSELECT 1;\n', 'utf8'));
    expect(detectFormatFromBuffer(gzSql, 'backup.sql.gz')).toBe('plain-gz');
    expect(detectFormatFromBuffer(gzSql, 'backup.bin')).toBe('plain-gz');

    // Gzipped PGDMP custom dump (.dump.gz and disguised .bin / .sql.gz)
    const gzCustom = zlib.gzipSync(Buffer.from('PGDMP\x01\x0e\x00', 'binary'));
    expect(() => detectFormatFromBuffer(gzCustom, 'backup.dump.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(gzCustom, 'disguised.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );

    // Gzipped tar archive (toc.dat prefix and ustar magic at offset 257)
    const gzTarToc = zlib.gzipSync(Buffer.from('toc.dat\0payload', 'binary'));
    expect(() => detectFormatFromBuffer(gzTarToc, 'backup.tar.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(gzTarToc, 'disguised.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );

    const ustarHeader = buildValidTarHeader('archive.sql');
    const gzUstar = zlib.gzipSync(ustarHeader);
    expect(() => detectFormatFromBuffer(gzUstar, 'backup.tgz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(gzUstar, 'disguised.bin')).toThrow(
      UnsupportedBackupFormatError,
    );

    // Double-gzipped plain SQL (.sql.gz.gz and disguised .sql.gz)
    const doubleGz = zlib.gzipSync(gzSql);
    expect(() => detectFormatFromBuffer(doubleGz, 'backup.sql.gz.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(doubleGz, 'disguised.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );

    // Extension-based rejection when truncated gzip header is provided
    const truncGz = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00]);
    expect(() => detectFormatFromBuffer(truncGz, 'backup.dump.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(truncGz, 'backup.tar.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(truncGz, 'backup.sql.gz.gz')).toThrow(
      UnsupportedBackupFormatError,
    );

    // Bounded memory protection against highly compressible gzip-bomb tar/PGDMP headers
    const tarBomb = Buffer.alloc(4 * 1024 * 1024, 0);
    tarBomb.write('toc.dat', 0, 'ascii');
    tarBomb.write('ustar', 257, 'ascii');
    const gzTarBomb = zlib.gzipSync(tarBomb);
    expect(() => detectFormatFromBuffer(gzTarBomb.subarray(0, 512), 'bomb.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
  });

  it('parses variable-length RFC 1952 gzip headers (>4096 B FCOMMENT/FEXTRA/FNAME/FHCRC) and rejects unsupported payloads or oversized/malformed headers at preflight (BC-R4-05)', async () => {
    const largeComment = 'c'.repeat(4500);
    const largeExtra = Buffer.alloc(4500, 0x41);
    const largeFname = 'f'.repeat(4500);

    const pgdmpPayload = Buffer.from('PGDMP\x01\x0e\x00' + 'payload', 'binary');
    const tarTocPayload = Buffer.from('toc.dat\0payload', 'binary');
    const ustarPayload = buildValidTarHeader('archive.sql');
    const innerGzPayload = zlib.gzipSync(Buffer.from('SELECT 1;\n', 'utf8'));
    const validSqlPayload = Buffer.from('-- PostgreSQL database dump\nSELECT 1;\n', 'utf8');

    // Valid plain SQL with >4096 B FCOMMENT + FEXTRA + FNAME + FHCRC is accepted as plain-gz
    const validLargeHeader = buildGzipWithHeaderFields(validSqlPayload, {
      extra: Buffer.alloc(2000, 0x20),
      fname: 'n'.repeat(2000),
      fcomment: 'm'.repeat(2000),
      fhcrc: true,
    });
    expect(detectFormatFromBuffer(validLargeHeader, 'backup.sql.gz')).toBe('plain-gz');

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-fmt-r4-'));
    try {
      const validFile = path.join(tmpDir, 'valid-large-hdr.sql.gz');
      await fsp.writeFile(validFile, validLargeHeader);
      const validFh = await fsp.open(validFile, 'r');
      try {
        expect(await detectBackupFormatFromHandle(validFh, validFile)).toBe('plain-gz');
      } finally {
        await validFh.close();
      }

      // Disguised PGDMP / tar / double-gzip behind >4096 B FCOMMENT, FEXTRA, or FNAME must be rejected
      const badCases: Array<{ name: string; buf: Buffer }> = [
        { name: 'pgdmp-fcomment.sql.gz', buf: buildGzipWithHeaderFields(pgdmpPayload, { fcomment: largeComment }) },
        { name: 'pgdmp-fextra.sql.gz', buf: buildGzipWithHeaderFields(pgdmpPayload, { extra: largeExtra }) },
        { name: 'pgdmp-fname.sql.gz', buf: buildGzipWithHeaderFields(pgdmpPayload, { fname: largeFname }) },
        {
          name: 'tar-toc-combined.sql.gz',
          buf: buildGzipWithHeaderFields(tarTocPayload, {
            extra: Buffer.alloc(1800, 0x42),
            fname: 'a'.repeat(1800),
            fcomment: 'b'.repeat(1800),
            fhcrc: true,
          }),
        },
        { name: 'tar-ustar-fcomment.sql.gz', buf: buildGzipWithHeaderFields(ustarPayload, { fcomment: largeComment }) },
        { name: 'double-gz-fcomment.sql.gz', buf: buildGzipWithHeaderFields(innerGzPayload, { fcomment: largeComment }) },
      ];

      for (const { name, buf } of badCases) {
        expect(() => detectFormatFromBuffer(buf, name), name).toThrow(UnsupportedBackupFormatError);
        const filePath = path.join(tmpDir, name);
        await fsp.writeFile(filePath, buf);
        const fh = await fsp.open(filePath, 'r');
        try {
          await expect(detectBackupFormatFromHandle(fh, filePath), name).rejects.toThrow(
            UnsupportedBackupFormatError,
          );
        } finally {
          await fh.close();
        }
      }

      // Oversized RFC 1952 header (>128 KiB) must be rejected cleanly
      const oversizedHeader = buildGzipWithHeaderFields(validSqlPayload, {
        fcomment: 'x'.repeat(MAX_GZIP_HEADER_BYTES + 1024),
      });
      expect(() => detectFormatFromBuffer(oversizedHeader, 'oversized.sql.gz')).toThrow(
        UnsupportedBackupFormatError,
      );
      const oversizedFile = path.join(tmpDir, 'oversized.sql.gz');
      await fsp.writeFile(oversizedFile, oversizedHeader);
      const oversizedFh = await fsp.open(oversizedFile, 'r');
      try {
        await expect(detectBackupFormatFromHandle(oversizedFh, oversizedFile)).rejects.toThrow(
          UnsupportedBackupFormatError,
        );
      } finally {
        await oversizedFh.close();
      }

      // Truncated/unterminated FCOMMENT header and reserved FLG bits must be rejected cleanly
      const truncatedComment = Buffer.concat([
        Buffer.from([0x1f, 0x8b, 0x08, 0x10, 0, 0, 0, 0, 0, 0xff]),
        Buffer.from('unterminated-comment-without-nul'),
      ]);
      expect(() => detectFormatFromBuffer(truncatedComment, 'trunc.sql.gz')).toThrow(
        UnsupportedBackupFormatError,
      );

      const reservedFlags = Buffer.from([0x1f, 0x8b, 0x08, 0xe0, 0, 0, 0, 0, 0, 0xff, 0x03, 0x00]);
      expect(() => detectFormatFromBuffer(reservedFlags, 'reserved.sql.gz')).toThrow(
        UnsupportedBackupFormatError,
      );

      const truncFile = path.join(tmpDir, 'short.sql.gz');
      await fsp.writeFile(truncFile, Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00]));
      const shortFh = await fsp.open(truncFile, 'r');
      try {
        await expect(detectBackupFormatFromHandle(shortFh, truncFile)).rejects.toThrow(
          UnsupportedBackupFormatError,
        );
      } finally {
        await shortFh.close();
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('inspects multi-member concatenated gzip streams and rejects disguised archives or excessive empty-member chains (PR #7 P1-1)', async () => {
    const emptyMember = zlib.gzipSync(Buffer.alloc(0));
    const pgdmpMember = zlib.gzipSync(Buffer.from('PGDMP\x01\x0e\x00rest', 'binary'));

    const ustarPayload = buildValidTarHeader('archive.sql');
    const ustarMember = zlib.gzipSync(ustarPayload);

    const doubleGzMember = zlib.gzipSync(zlib.gzipSync(Buffer.from('SELECT 1;\n', 'utf8')));

    // Split PGDMP magic across two gzip members ("PGDM" + "P\x01\x0e\x00rest")
    const splitMagic = Buffer.concat([
      zlib.gzipSync(Buffer.from('PGDM', 'binary')),
      zlib.gzipSync(Buffer.from('P\x01\x0e\x00rest', 'binary')),
    ]);

    // Empty member followed by large-header (>4096 B FCOMMENT) PGDMP member
    const emptyPlusLargeHeaderPgdmp = Buffer.concat([
      emptyMember,
      buildGzipWithHeaderFields(Buffer.from('PGDMP\x01\x0e\x00rest', 'binary'), {
        fcomment: 'c'.repeat(4500),
      }),
    ]);

    // Excessive empty-member chain exceeding MAX_GZIP_PREFLIGHT_MEMBERS
    const excessiveEmptyChain = Buffer.concat([
      ...Array.from({ length: MAX_GZIP_PREFLIGHT_MEMBERS + 2 }, () => emptyMember),
      zlib.gzipSync(Buffer.from('SELECT 1;\n', 'utf8')),
    ]);

    // Valid multi-member SQL dump must still be accepted as plain-gz
    const validMultiMemberSql = Buffer.concat([
      zlib.gzipSync(Buffer.from('-- a\n', 'utf8')),
      zlib.gzipSync(Buffer.from('SELECT 1;\n', 'utf8')),
    ]);

    expect(detectFormatFromBuffer(validMultiMemberSql, 'valid-multi.sql.gz')).toBe('plain-gz');

    const badMultiCases: Array<{ name: string; buf: Buffer }> = [
      { name: 'empty-plus-pgdmp.sql.gz', buf: Buffer.concat([emptyMember, pgdmpMember]) },
      { name: 'empty-plus-ustar.sql.gz', buf: Buffer.concat([emptyMember, ustarMember]) },
      { name: 'empty-plus-double-gz.sql.gz', buf: Buffer.concat([emptyMember, doubleGzMember]) },
      { name: 'split-pgdmp-magic.sql.gz', buf: splitMagic },
      { name: 'empty-plus-large-hdr-pgdmp.sql.gz', buf: emptyPlusLargeHeaderPgdmp },
      { name: 'excessive-empty-members.sql.gz', buf: excessiveEmptyChain },
    ];

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-fmt-multi-'));
    try {
      const validFile = path.join(tmpDir, 'valid-multi.sql.gz');
      await fsp.writeFile(validFile, validMultiMemberSql);
      const validFh = await fsp.open(validFile, 'r');
      try {
        expect(await detectBackupFormatFromHandle(validFh, validFile)).toBe('plain-gz');
      } finally {
        await validFh.close();
      }

      for (const { name, buf } of badMultiCases) {
        expect(() => detectFormatFromBuffer(buf, name), name).toThrow(UnsupportedBackupFormatError);
        const filePath = path.join(tmpDir, name);
        await fsp.writeFile(filePath, buf);
        const fh = await fsp.open(filePath, 'r');
        try {
          await expect(detectBackupFormatFromHandle(fh, filePath), name).rejects.toThrow(
            UnsupportedBackupFormatError,
          );
        } finally {
          await fh.close();
        }
      }

      // Exact chunk-boundary regressions (4096 B initial read and 20480 B = 4096 + 16384 B)
      const buildExactSizeMember = (payload: Buffer, targetBytes: number): Buffer => {
        const base = buildGzipWithHeaderFields(payload, { fcomment: '' });
        const padLen = targetBytes - base.length;
        expect(padLen).toBeGreaterThanOrEqual(0);
        const padded = buildGzipWithHeaderFields(payload, { fcomment: 'c'.repeat(padLen) });
        expect(padded.length).toBe(targetBytes);
        return padded;
      };

      const boundaryRejectCases: Array<{ name: string; buf: Buffer }> = [
        {
          name: 'exact-4096-empty-plus-pgdmp.sql.gz',
          buf: Buffer.concat([buildExactSizeMember(Buffer.alloc(0), 4096), pgdmpMember]),
        },
        {
          name: 'exact-4096-split-pgdm-plus-p.sql.gz',
          buf: Buffer.concat([
            buildExactSizeMember(Buffer.from('PGDM', 'binary'), 4096),
            zlib.gzipSync(Buffer.from('P\x01\x0e\x00rest', 'binary')),
          ]),
        },
        {
          name: 'exact-20480-empty-plus-pgdmp.sql.gz',
          buf: Buffer.concat([buildExactSizeMember(Buffer.alloc(0), 4096 + 16384), pgdmpMember]),
        },
      ];

      for (const { name, buf } of boundaryRejectCases) {
        const filePath = path.join(tmpDir, name);
        await fsp.writeFile(filePath, buf);
        const fh = await fsp.open(filePath, 'r');
        try {
          await expect(detectBackupFormatFromHandle(fh, filePath), name).rejects.toThrow(
            UnsupportedBackupFormatError,
          );
        } finally {
          await fh.close();
        }
      }

      // Valid single-member SQL padded via FCOMMENT to exact 4096 B and 20480 B (exact EOF on chunk boundary)
      const shortSqlPayload = Buffer.from('SELECT 1;\n', 'utf8');
      for (const exactSize of [4096, 4096 + 16384]) {
        const validExact = buildExactSizeMember(shortSqlPayload, exactSize);
        const filePath = path.join(tmpDir, `valid-exact-${exactSize}.sql.gz`);
        await fsp.writeFile(filePath, validExact);
        const fh = await fsp.open(filePath, 'r');
        try {
          expect(await detectBackupFormatFromHandle(fh, filePath)).toBe('plain-gz');
        } finally {
          await fh.close();
        }
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects RFC 1951 empty DEFLATE stored-block padding hiding >64 KiB PGDMP or exceeding bounded preflight budget while accepting valid padded SQL (BC-29R2-05)', async () => {
    const buildGzipWithEmptyStoredBlocks = (
      emptyBlockCount: number,
      payload: Buffer,
      midChunks?: Array<{ literal: Buffer; emptyBlocksAfter: number }>,
    ): Buffer => {
      const emptyStoredBlock = Buffer.from([0x00, 0x00, 0x00, 0xff, 0xff]);
      const deflateParts: Buffer[] = [];
      for (let i = 0; i < emptyBlockCount; i++) {
        deflateParts.push(emptyStoredBlock);
      }
      let fullPayload = Buffer.alloc(0);
      if (midChunks) {
        for (const chunk of midChunks) {
          const len = chunk.literal.length;
          const nlen = (~len) & 0xffff;
          const hdr = Buffer.alloc(5);
          hdr[0] = 0x00; // non-final stored block
          hdr.writeUInt16LE(len, 1);
          hdr.writeUInt16LE(nlen, 3);
          deflateParts.push(hdr, chunk.literal);
          for (let i = 0; i < chunk.emptyBlocksAfter; i++) {
            deflateParts.push(emptyStoredBlock);
          }
          fullPayload = Buffer.concat([fullPayload, chunk.literal]);
        }
      }
      deflateParts.push(zlib.deflateRawSync(payload));
      fullPayload = Buffer.concat([fullPayload, payload]);

      const gzipHeader = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
      const trailer = Buffer.alloc(8);
      trailer.writeUInt32LE(zlib.crc32(fullPayload) >>> 0, 0);
      trailer.writeUInt32LE(fullPayload.length >>> 0, 4);
      return Buffer.concat([gzipHeader, ...deflateParts, trailer]);
    };

    const largePgdmp = Buffer.concat([
      Buffer.from('PGDMP\x01\x0e\x00', 'binary'),
      Buffer.alloc(72 * 1024, 0x41),
    ]);
    const padded900Pgdmp = buildGzipWithEmptyStoredBlocks(900, largePgdmp);
    // Confirm the synthesized archive is a valid RFC 1952 gzip stream decompressing to PGDMP
    expect(zlib.gunzipSync(padded900Pgdmp).subarray(0, 5).toString('ascii')).toBe('PGDMP');

    // Split magic across empty stored blocks ("PG" inside first 4096 B, then 900 empty blocks, then "DMP...")
    const splitMagicStoredBlocks = buildGzipWithEmptyStoredBlocks(
      800,
      Buffer.concat([Buffer.from('DMP\x01\x0e\x00', 'binary'), Buffer.alloc(72 * 1024, 0x42)]),
      [{ literal: Buffer.from('PG', 'binary'), emptyBlocksAfter: 900 }],
    );
    expect(zlib.gunzipSync(splitMagicStoredBlocks).subarray(0, 5).toString('ascii')).toBe('PGDMP');

    // Excessive empty stored blocks exceeding MAX_GZIP_PREFLIGHT_DEFLATE_BYTES (64 KiB)
    const excessiveBlocks = Math.ceil(MAX_GZIP_PREFLIGHT_DEFLATE_BYTES / 5) + 50;
    const excessivePaddedSql = buildGzipWithEmptyStoredBlocks(
      excessiveBlocks,
      Buffer.from('-- PostgreSQL database dump\nSELECT 1;\n', 'utf8'),
    );

    // Valid SQL with a modest number of empty stored blocks (both <4096 B and >4096 B within 64 KiB budget)
    const validPaddedSmall = buildGzipWithEmptyStoredBlocks(
      100,
      Buffer.from('-- PostgreSQL database dump\nSELECT 1;\n'.repeat(20), 'utf8'),
    );
    const validPadded900Sql = buildGzipWithEmptyStoredBlocks(
      900,
      Buffer.from('-- PostgreSQL database dump\nSELECT 1;\n'.repeat(2000), 'utf8'),
    );

    expect(detectFormatFromBuffer(validPaddedSmall, 'valid-small.sql.gz')).toBe('plain-gz');
    expect(detectFormatFromBuffer(validPadded900Sql, 'valid-900.sql.gz')).toBe('plain-gz');
    expect(() => detectFormatFromBuffer(padded900Pgdmp, 'padded-pgdmp.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(splitMagicStoredBlocks, 'split-pgdmp.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(excessivePaddedSql, 'excessive.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-fmt-r2-05-'));
    try {
      for (const [name, buf] of [
        ['valid-small.sql.gz', validPaddedSmall],
        ['valid-900.sql.gz', validPadded900Sql],
      ] as const) {
        const p = path.join(tmpDir, name);
        await fsp.writeFile(p, buf);
        const fh = await fsp.open(p, 'r');
        try {
          expect(await detectBackupFormatFromHandle(fh, p), name).toBe('plain-gz');
        } finally {
          await fh.close();
        }
      }

      for (const [name, buf] of [
        ['padded-900-pgdmp.sql.gz', padded900Pgdmp],
        ['split-stored-pgdmp.sql.gz', splitMagicStoredBlocks],
        ['excessive-stored-blocks.sql.gz', excessivePaddedSql],
      ] as const) {
        const p = path.join(tmpDir, name);
        await fsp.writeFile(p, buf);
        const fh = await fsp.open(p, 'r');
        try {
          await expect(detectBackupFormatFromHandle(fh, p), name).rejects.toThrow(
            UnsupportedBackupFormatError,
          );
        } finally {
          await fh.close();
        }
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('detects POSIX PAX tar archives (pax_global_header) and large multi-member pigz-style .sql.gz streams', async () => {
    // PAX global header (typeflag 'g' at offset 156, ustar\000 magic at offset 257, valid checksum)
    const paxHeader = buildValidTarHeader('pax_global_header', { typeflag: 'g' });
    expect(detectFormatFromBuffer(paxHeader, 'pg-backup.tar')).toBe('tar');
    expect(detectFormatFromBuffer(paxHeader, 'archive.bin')).toBe('tar');

    // Multi-member pigz-style .sql.gz: short SQL header member + large (>64 KiB decompressed) SQL member
    const pigzStyle = Buffer.concat([
      zlib.gzipSync(Buffer.from('-- PostgreSQL database dump\nSET search_path = \'\';\n', 'utf8')),
      zlib.gzipSync(Buffer.from('INSERT INTO public.items VALUES (1);\n'.repeat(3000), 'utf8')),
    ]);
    expect(detectFormatFromBuffer(pigzStyle, 'pigz-dump.sql.gz')).toBe('plain-gz');

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-fmt-pigz-'));
    try {
      const pigzPath = path.join(tmpDir, 'pigz-dump.sql.gz');
      await fsp.writeFile(pigzPath, pigzStyle);
      const fh = await fsp.open(pigzPath, 'r');
      try {
        expect(await detectBackupFormatFromHandle(fh, pigzPath)).toBe('plain-gz');
      } finally {
        await fh.close();
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('does not misclassify plain SQL or .sql.gz containing "ustar"/"mustard_orders" at offset 257 while still rejecting real POSIX/GNU tar archives (BC-R10-03)', async () => {
    const mustardSql = Buffer.from(
      `-- ${'x'.repeat(253)}mustard_orders\nCREATE TABLE public.mustard_orders(id int);\n${'INSERT INTO public.mustard_orders VALUES (1);\n'.repeat(15)}`,
      'utf8',
    );
    expect(mustardSql.subarray(257, 262).toString('ascii')).toBe('ustar');
    const mustardGz = zlib.gzipSync(mustardSql);

    // 1. Plain SQL and gzipped SQL with "mustard_orders" at offset 257 must be detected as plain/plain-gz
    expect(detectFormatFromBuffer(mustardSql, 'mustard.sql')).toBe('plain');
    expect(detectFormatFromBuffer(mustardSql, 'mustard.bin')).toBe('plain');
    expect(detectFormatFromBuffer(mustardGz, 'mustard.sql.gz')).toBe('plain-gz');
    expect(() => assertSupportedDecompressedGzipPayload(mustardSql)).not.toThrow();

    // 2. Spoofed 8-byte "ustar\000" at offset 257 without a valid 512-byte tar checksum must NOT match tar
    const badChecksumTar = buildValidTarHeader('fake.sql');
    badChecksumTar[500] = 0x41; // invalidate checksum
    expect(detectFormatFromBuffer(badChecksumTar, 'fake.bin')).toBe('plain');

    // 3. Real POSIX ustar and GNU tar headers (both raw and disguised .sql.gz) MUST still be detected/rejected
    const posixTar = buildValidTarHeader('data.sql');
    const gnuTar = buildValidTarHeader('data.sql', { gnu: true });
    expect(detectFormatFromBuffer(posixTar, 'archive.bin')).toBe('tar');
    expect(detectFormatFromBuffer(gnuTar, 'archive.bin')).toBe('tar');
    expect(() => detectFormatFromBuffer(zlib.gzipSync(posixTar), 'disguised-posix.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );
    expect(() => detectFormatFromBuffer(zlib.gzipSync(gnuTar), 'disguised-gnu.sql.gz')).toThrow(
      UnsupportedBackupFormatError,
    );

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-r10-03-'));
    try {
      const sqlPath = path.join(tmpDir, 'mustard.sql');
      const gzPath = path.join(tmpDir, 'mustard.sql.gz');
      const disguisedTarGz = path.join(tmpDir, 'disguised.sql.gz');
      await fsp.writeFile(sqlPath, mustardSql);
      await fsp.writeFile(gzPath, mustardGz);
      await fsp.writeFile(disguisedTarGz, zlib.gzipSync(gnuTar));

      expect(await detectBackupFormat(sqlPath)).toBe('plain');
      expect(await detectBackupFormat(gzPath)).toBe('plain-gz');
      expect(await resolveBackupFormat(gzPath, 'plain-gz')).toEqual({
        detectedFormat: 'plain-gz',
        formatUsed: 'plain-gz',
      });
      await expect(resolveBackupFormat(disguisedTarGz, 'plain-gz')).rejects.toThrow(
        UnsupportedBackupFormatError,
      );
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('handles truncated 2-byte and 6-byte gzip headers consistently across detectFormatFromBuffer and detectBackupFormatFromHandle (P2 #5)', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-p2-05-'));
    try {
      for (const [name, buf] of [
        ['two-byte.sql.gz', Buffer.from([0x1f, 0x8b])],
        ['six-byte.sql.gz', Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00])],
      ] as const) {
        expect(() => detectFormatFromBuffer(buf, name), name).toThrow(UnsupportedBackupFormatError);
        const filePath = path.join(tmpDir, name);
        await fsp.writeFile(filePath, buf);
        const fh = await fsp.open(filePath, 'r');
        try {
          await expect(detectBackupFormatFromHandle(fh, filePath), name).rejects.toThrow(
            UnsupportedBackupFormatError,
          );
        } finally {
          await fh.close();
        }
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

function buildTarHeader(options: {
  name: string;
  size: number | Buffer;
  typeflag?: string;
  corruptChecksum?: boolean;
  rawChecksumField?: Buffer;
}): Buffer {
  const hdr = Buffer.alloc(512, 0);
  hdr.write(options.name, 0, 'ascii');
  hdr.write('0000644\0', 100, 'ascii');
  hdr.write('0000000\0', 108, 'ascii');
  hdr.write('0000000\0', 116, 'ascii');
  if (Buffer.isBuffer(options.size)) {
    options.size.copy(hdr, 124, 0, Math.min(12, options.size.length));
  } else {
    hdr.write(`${options.size.toString(8).padStart(11, '0')}\0`, 124, 'ascii');
  }
  hdr.write('00000000000\0', 136, 'ascii');
  hdr.fill(0x20, 148, 156);
  hdr[156] = (options.typeflag ?? '0').charCodeAt(0);
  hdr.write('ustar\0', 257, 'ascii');
  hdr.write('00', 263, 'ascii');

  if (options.rawChecksumField) {
    options.rawChecksumField.copy(hdr, 148, 0, Math.min(8, options.rawChecksumField.length));
  } else {
    let sum = 0;
    for (let i = 0; i < 512; i++) {
      sum += hdr[i] ?? 0;
    }
    if (options.corruptChecksum) {
      sum += 1;
    }
    hdr.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');
  }
  return hdr;
}

function buildTarMember(name: string, payload: Buffer, typeflag = '0'): Buffer {
  const header = buildTarHeader({ name, size: payload.length, typeflag });
  const padLen = (512 - (payload.length % 512)) % 512;
  return Buffer.concat([header, payload, Buffer.alloc(padLen, 0)]);
}

function buildPaxRecord(key: string, value: string): Buffer {
  const body = ` ${key}=${value}\n`;
  let len = Buffer.byteLength(body, 'utf8') + 1;
  while (true) {
    const candidate = `${len}${body}`;
    const byteLen = Buffer.byteLength(candidate, 'utf8');
    if (byteLen === len) {
      return Buffer.from(candidate, 'utf8');
    }
    len = byteLen;
  }
}

async function runTarValidator(buf: Buffer, chunkSize: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for (let i = 0; i < buf.length; i += chunkSize) {
    chunks.push(buf.subarray(i, Math.min(i + chunkSize, buf.length)));
  }
  let validatedEof = false;
  const validator = createTarFrameValidatorTransform({
    onValidatedEof: () => {
      validatedEof = true;
    },
  });
  const outChunks: Buffer[] = [];
  const sink = new Writable({
    write(chunk: Buffer, _enc, cb) {
      outChunks.push(Buffer.from(chunk));
      cb();
    },
  });

  await new Promise<void>((resolve, reject) => {
    const src = Readable.from(chunks);
    validator.on('error', reject);
    sink.on('error', reject);
    sink.on('finish', resolve);
    src.pipe(validator).pipe(sink);
  });

  expect(validatedEof).toBe(true);
  return Buffer.concat(outChunks);
}

describe('createTarFrameValidatorTransform (BC-30R2-01)', () => {
  it('accepts valid single-table, multi-table, 10 KiB zero-padded, GNU base-256, and PAX size-override tar archives across arbitrary chunk sizes', async () => {
    const singleTableTar = Buffer.concat([
      buildTarMember('toc.dat', Buffer.from('PGDMP\x01\x0f\x00toc-content', 'binary')),
      buildTarMember('3001.dat', Buffer.from('1\talice\n2\tbob\n\\.\n', 'utf8')),
      Buffer.alloc(1024, 0),
    ]);

    const multiTableTar = Buffer.concat([
      buildTarMember('toc.dat', Buffer.from('PGDMP\x01\x0f\x00multi-toc', 'binary')),
      buildTarMember('3001.dat', Buffer.from('1\tuser\n'.repeat(120), 'utf8')),
      buildTarMember('3002.dat', Buffer.from('1\torder\n'.repeat(120), 'utf8')),
      buildTarMember('restore.sql', Buffer.from('SELECT 1;\n', 'utf8')),
      // 10 KiB blocking-factor trailing zero padding (more than 2 zero blocks)
      Buffer.alloc(10 * 1024, 0),
    ]);

    // GNU base-256 non-negative binary size encoding (high bit 0x80 set)
    const gnuPayload = Buffer.alloc(777, 0x41);
    const gnuSizeField = Buffer.alloc(12, 0);
    gnuSizeField[0] = 0x80;
    gnuSizeField.writeUInt32BE(gnuPayload.length, 8);
    const gnuBase256Tar = Buffer.concat([
      buildTarHeader({ name: 'gnu_member.dat', size: gnuSizeField }),
      gnuPayload,
      Buffer.alloc(512 - (gnuPayload.length % 512), 0),
      Buffer.alloc(1024, 0),
    ]);

    // PAX local ('x') size override (header size = 0, PAX record overrides to 600 bytes)
    const paxPayload = Buffer.alloc(600, 0x42);
    const paxRec = Buffer.concat([
      buildPaxRecord('path', 'very-long-pax-member.dat'),
      buildPaxRecord('size', String(paxPayload.length)),
    ]);
    const paxLocalTar = Buffer.concat([
      buildTarMember('PaxHeaders/member', paxRec, 'x'),
      buildTarHeader({ name: 'member.dat', size: 0 }),
      paxPayload,
      Buffer.alloc(512 - (paxPayload.length % 512), 0),
      Buffer.alloc(1024, 0),
    ]);

    // PAX global ('g') size override followed by global size unset (`size=`)
    const paxGlobalPayload = Buffer.alloc(520, 0x43);
    const paxGlobalTar = Buffer.concat([
      buildTarMember('pax_global_header', buildPaxRecord('size', String(paxGlobalPayload.length)), 'g'),
      buildTarHeader({ name: 'g1.dat', size: 0 }),
      paxGlobalPayload,
      Buffer.alloc(512 - (paxGlobalPayload.length % 512), 0),
      buildTarMember('pax_global_header', buildPaxRecord('size', ''), 'g'),
      buildTarMember('g2.dat', Buffer.from('normal-size\n', 'utf8')),
      Buffer.alloc(1024, 0),
    ]);

    // PAX 'x' size override followed by GNU 'L' longname metadata header:
    // GNU 'L' must use its own header size and preserve the PAX 'x' size override for the real target member
    const paxPlusGnuPayload = Buffer.alloc(600, 0x44);
    const paxPlusGnuTar = Buffer.concat([
      buildTarMember('PaxHeaders/longmember', buildPaxRecord('size', String(paxPlusGnuPayload.length)), 'x'),
      buildTarMember('././@LongLink', Buffer.from('very/long/gnu/member/name.dat\0', 'utf8'), 'L'),
      buildTarHeader({ name: 'truncated_name', size: 0 }),
      paxPlusGnuPayload,
      Buffer.alloc(512 - (paxPlusGnuPayload.length % 512), 0),
      Buffer.alloc(1024, 0),
    ]);

    // BC-30R4B-P2-01: PAX global ('g') size MUST be preserved when a local PAX ('x')
    // header omits `size=` (e.g. only `path=` / `mtime=`), overridden when local `'x'`
    // explicitly sets `size=`, and retained across subsequent entries.
    const paxGlobalInheritedPayload = Buffer.alloc(520, 0x45);
    const paxLocalOverridePayload = Buffer.alloc(640, 0x46);
    const paxGlobalWithLocalMetaTar = Buffer.concat([
      buildTarMember(
        'pax_global_header',
        buildPaxRecord('size', String(paxGlobalInheritedPayload.length)),
        'g',
      ),
      // Entry 1: local 'x' without size= (only path= and mtime=) must inherit global size (520)
      buildTarMember(
        'PaxHeaders/e1',
        Buffer.concat([
          buildPaxRecord('path', 'dir/inherited-from-global.dat'),
          buildPaxRecord('mtime', '1700000000.123456'),
        ]),
        'x',
      ),
      buildTarHeader({ name: 'e1.dat', size: 0 }),
      paxGlobalInheritedPayload,
      Buffer.alloc(512 - (paxGlobalInheritedPayload.length % 512), 0),
      // Entry 2: local 'x' WITH size= overrides global size to 640 for this entry only
      buildTarMember(
        'PaxHeaders/e2',
        Buffer.concat([
          buildPaxRecord('path', 'dir/local-override.dat'),
          buildPaxRecord('size', String(paxLocalOverridePayload.length)),
        ]),
        'x',
      ),
      buildTarHeader({ name: 'e2.dat', size: 0 }),
      paxLocalOverridePayload,
      Buffer.alloc(512 - (paxLocalOverridePayload.length % 512), 0),
      // Entry 3: no local 'x', still inherits global size (520)
      buildTarHeader({ name: 'e3.dat', size: 0 }),
      paxGlobalInheritedPayload,
      Buffer.alloc(512 - (paxGlobalInheritedPayload.length % 512), 0),
      // Entry 4: consecutive local 'x' headers (size= then mtime=) preserve local size (640)
      buildTarMember('PaxHeaders/e4a', buildPaxRecord('size', String(paxLocalOverridePayload.length)), 'x'),
      buildTarMember('PaxHeaders/e4b', buildPaxRecord('mtime', '1700000001'), 'x'),
      buildTarHeader({ name: 'e4.dat', size: 0 }),
      paxLocalOverridePayload,
      Buffer.alloc(512 - (paxLocalOverridePayload.length % 512), 0),
      // Entry 5: another local 'x' omitting size= still inherits global size (520)
      buildTarMember('PaxHeaders/e5', buildPaxRecord('mtime', '1700000002'), 'x'),
      buildTarHeader({ name: 'e5.dat', size: 0 }),
      paxGlobalInheritedPayload,
      Buffer.alloc(512 - (paxGlobalInheritedPayload.length % 512), 0),
      Buffer.alloc(1024, 0),
    ]);

    for (const chunkSize of [1, 17, 511, 513, 65536]) {
      expect((await runTarValidator(singleTableTar, chunkSize)).equals(singleTableTar)).toBe(true);
      expect((await runTarValidator(multiTableTar, chunkSize)).equals(multiTableTar)).toBe(true);
      expect((await runTarValidator(gnuBase256Tar, chunkSize)).equals(gnuBase256Tar)).toBe(true);
      expect((await runTarValidator(paxLocalTar, chunkSize)).equals(paxLocalTar)).toBe(true);
      expect((await runTarValidator(paxGlobalTar, chunkSize)).equals(paxGlobalTar)).toBe(true);
      expect((await runTarValidator(paxPlusGnuTar, chunkSize)).equals(paxPlusGnuTar)).toBe(true);
      expect(
        (await runTarValidator(paxGlobalWithLocalMetaTar, chunkSize)).equals(
          paxGlobalWithLocalMetaTar,
        ),
      ).toBe(true);
    }
  });

  it('rejects truncated headers, payloads, alignment padding, bad checksums, invalid sizes, missing/single EOF blocks, trailing garbage, and 0-member archives', async () => {
    const validMember = buildTarMember('3001.dat', Buffer.alloc(600, 0x61)); // 512 hdr + 600 payload + 424 pad = 1536 B
    const validTar = Buffer.concat([validMember, Buffer.alloc(1024, 0)]);

    const negGnuSize = Buffer.alloc(12, 0xff);
    const overflowGnuSize = Buffer.alloc(12, 0);
    overflowGnuSize[0] = 0x80;
    overflowGnuSize[1] = 0x01; // > Number.MAX_SAFE_INTEGER

    const badCases: Array<{ name: string; buf: Buffer; expectedRe: RegExp }> = [
      {
        name: 'empty stream (0 bytes)',
        buf: Buffer.alloc(0),
        expectedRe: /empty/i,
      },
      {
        name: 'truncated header (< 512 bytes)',
        buf: validTar.subarray(0, 300),
        expectedRe: /multiple of 512/i,
      },
      {
        name: 'truncated mid-payload',
        buf: validTar.subarray(0, 800),
        expectedRe: /member payload ended prematurely/i,
      },
      {
        name: 'truncated alignment padding',
        buf: validTar.subarray(0, 512 + 600 + 100),
        expectedRe: /alignment padding ended prematurely/i,
      },
      {
        name: 'bad header checksum',
        buf: Buffer.concat([
          buildTarHeader({ name: 'bad.dat', size: 0, corruptChecksum: true }),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /checksum mismatch/i,
      },
      {
        name: 'empty/garbage header checksum',
        buf: Buffer.concat([
          buildTarHeader({ name: 'bad.dat', size: 0, rawChecksumField: Buffer.from('        ', 'ascii') }),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /header checksum/i,
      },
      {
        name: 'invalid octal member size',
        buf: Buffer.concat([
          buildTarHeader({ name: 'bad.dat', size: Buffer.from('00000000089\0', 'ascii') }),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /member size/i,
      },
      {
        name: 'negative GNU base-256 member size (0xff)',
        buf: Buffer.concat([
          buildTarHeader({ name: 'neg.dat', size: negGnuSize }),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /negative GNU base-256/i,
      },
      {
        name: 'overflow GNU base-256 member size',
        buf: Buffer.concat([
          buildTarHeader({ name: 'big.dat', size: overflowGnuSize }),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /exceeds safe integer/i,
      },
      {
        name: 'missing EOF zero blocks',
        buf: validMember,
        expectedRe: /missing required double 512-byte all-zero EOF blocks/i,
      },
      {
        name: 'single all-zero EOF block',
        buf: Buffer.concat([validMember, Buffer.alloc(512, 0)]),
        expectedRe: /only 1 all-zero EOF block/i,
      },
      {
        name: 'non-zero block after single zero EOF block',
        buf: Buffer.concat([validMember, Buffer.alloc(512, 0), validMember, Buffer.alloc(1024, 0)]),
        expectedRe: /single all-zero EOF block/i,
      },
      {
        name: 'trailing non-zero garbage block after double-zero EOF',
        buf: Buffer.concat([validTar, Buffer.alloc(511, 0), Buffer.from([0x01])]),
        expectedRe: /trailing non-zero garbage/i,
      },
      {
        name: 'partial trailing bytes after double-zero EOF (< 512 B)',
        buf: Buffer.concat([validTar, Buffer.alloc(64, 0)]),
        expectedRe: /multiple of 512/i,
      },
      {
        name: 'all-zero 0-member archive',
        buf: Buffer.alloc(2048, 0),
        expectedRe: /0 tar members/i,
      },
      {
        name: 'dangling PAX extended header before EOF',
        buf: Buffer.concat([
          buildTarMember('PaxHeaders/dangling', buildPaxRecord('size', '10'), 'x'),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /dangling PAX extended header/i,
      },
      {
        name: 'dangling GNU L longname metadata header after a valid member before EOF',
        buf: Buffer.concat([
          validMember,
          buildTarMember('././@LongLink', Buffer.from('dangling-long-name.dat\0', 'utf8'), 'L'),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /dangling GNU longname\/longlink/i,
      },
      {
        name: 'dangling GNU K longlink metadata header before EOF',
        buf: Buffer.concat([
          validMember,
          buildTarMember('././@LongLink', Buffer.from('dangling-link-target\0', 'utf8'), 'K'),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /dangling GNU longname\/longlink/i,
      },
      {
        name: 'oversized PAX extended header (> MAX_TAR_PAX_HEADER_BYTES)',
        buf: Buffer.concat([
          buildTarHeader({ name: 'PaxHeaders/huge', size: MAX_TAR_PAX_HEADER_BYTES + 1, typeflag: 'x' }),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /PAX extended header exceeds safety limit/i,
      },
      {
        name: 'malformed non-decimal PAX size override',
        buf: Buffer.concat([
          buildTarMember('PaxHeaders/badsize', buildPaxRecord('size', '-10'), 'x'),
          buildTarMember('a.dat', Buffer.from('hi'), '0'),
          Buffer.alloc(1024, 0),
        ]),
        expectedRe: /non-decimal PAX size/i,
      },
    ];

    for (const tc of badCases) {
      await expect(runTarValidator(tc.buf, 17), tc.name).rejects.toThrow(TarValidationError);
      await expect(runTarValidator(tc.buf, 513), tc.name).rejects.toThrow(tc.expectedRe);
    }

    // Also verify streamHandleWithSha256({ validateTarFrames: true }) preserves exact SHA-256 on both valid & truncated .tar
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-tar-stream-'));
    try {
      const validPath = path.join(tmpDir, 'valid.tar');
      const truncPath = path.join(tmpDir, 'trunc.tar');
      const truncBuf = validTar.subarray(0, Math.floor(validTar.length * 0.4));
      await Promise.all([fsp.writeFile(validPath, validTar), fsp.writeFile(truncPath, truncBuf)]);

      const expectedValidDigest = await sha256File(validPath);
      const expectedTruncDigest = await sha256File(truncPath);

      const validFh = await fsp.open(validPath, 'r');
      try {
        const sink = new Writable({ write(_c, _e, cb) { cb(); } });
        const done = new Promise<void>((resolve) => sink.on('finish', resolve));
        let err: Error | null = null;
        const streamer = await streamHandleWithSha256(validFh, sink, {
          validateTarFrames: true,
          onError: (e) => { err = e; },
        });
        await done;
        expect(err).toBeNull();
        expect(streamer.isCompleted()).toBe(true);
        expect(await streamer.finalize()).toEqual(expectedValidDigest);
      } finally {
        await validFh.close();
      }

      const truncFh = await fsp.open(truncPath, 'r');
      try {
        const sink = new Writable({ write(_c, _e, cb) { cb(); } });
        let capturedErr: Error | null = null;
        let streamerRef: Awaited<ReturnType<typeof streamHandleWithSha256>> | null = null;
        await new Promise<void>((resolve) => {
          void streamHandleWithSha256(truncFh, sink, {
            validateTarFrames: true,
            onError: (e) => {
              capturedErr = e;
              resolve();
            },
          }).then((s) => {
            streamerRef = s;
          });
        });
        expect(capturedErr).toBeInstanceOf(TarValidationError);
        expect(streamerRef!.isCompleted()).toBe(false);
        expect(await streamerRef!.finalize()).toEqual(expectedTruncDigest);
      } finally {
        await truncFh.close();
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
