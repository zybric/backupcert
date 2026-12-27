import { describe, expect, it } from 'vitest';
import { detectFormatFromBuffer } from '../../src/format.js';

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
});
