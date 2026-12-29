import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  detectBackupFormatFromHandle,
  detectFormatFromBuffer,
  MAX_GZIP_HEADER_BYTES,
  MAX_GZIP_PREFLIGHT_MEMBERS,
  UnsupportedBackupFormatError,
} from '../../src/format.js';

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
    const header = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00]);
    expect(detectFormatFromBuffer(header, 'backup.sql.gz')).toBe('plain-gz');
    expect(detectFormatFromBuffer(header, 'backup.bin')).toBe('plain-gz');
  });

  it('detects POSIX ustar tar format from offset 257 magic bytes', () => {
    const header = Buffer.alloc(512, 0);
    header.write('toc.dat', 0, 'ascii');
    header.write('ustar', 257, 'ascii');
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

    const ustarHeader = Buffer.alloc(512, 0);
    ustarHeader.write('archive.sql', 0, 'ascii');
    ustarHeader.write('ustar', 257, 'ascii');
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
    const ustarPayload = Buffer.alloc(512, 0);
    ustarPayload.write('archive.sql', 0, 'ascii');
    ustarPayload.write('ustar', 257, 'ascii');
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

    const ustarPayload = Buffer.alloc(512, 0);
    ustarPayload.write('archive.sql', 0, 'ascii');
    ustarPayload.write('ustar', 257, 'ascii');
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
});
