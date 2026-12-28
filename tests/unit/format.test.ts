import zlib from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { detectFormatFromBuffer, UnsupportedBackupFormatError } from '../../src/format.js';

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
});
