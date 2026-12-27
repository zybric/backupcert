import { describe, expect, it } from 'vitest';
import {
  canonicalizeJson,
  computePublicKeyFingerprint,
  generateEd25519KeyPair,
  ReportFormatError,
  signReport,
  verifySignedReport,
} from '../../src/crypto.js';
import { BackupCertReport } from '../../src/types.js';

function makeSampleReport(fingerprint: string): BackupCertReport {
  return {
    tool: { name: 'backupcert', version: '0.1.0' },
    drillId: '11111111-2222-3333-4444-555555555555',
    timestampUtc: '2026-12-27T10:00:00.000Z',
    label: 'prod-primary',
    status: 'PASS',
    frameworks: ['SOC2-A1.2', 'ISO27001-8.13', 'DORA-Art12'],
    backup: {
      fileName: 'prod.dump',
      sizeBytes: 4096,
      sha256: 'a'.repeat(64),
      detectedFormat: 'custom',
      formatUsed: 'custom',
    },
    environment: {
      pgImage: 'postgres:16-alpine',
      postgresVersion: 'PostgreSQL 16.6',
      networkMode: 'none',
      containerDestroyed: true,
      keepContainer: false,
    },
    timing: {
      bootDurationMs: 1200,
      restoreDurationMs: 450,
      verificationDurationMs: 150,
      rtoMs: 1800,
      rtoTargetMs: 10000,
      rtoWithinTarget: true,
    },
    restore: {
      success: true,
      exitCode: 0,
      errorSummary: null,
    },
    inventory: {
      schemaCount: 1,
      tableCount: 2,
      totalRows: 120,
      tables: [
        { schema: 'public', table: 'orders', columnCount: 4, rowCount: 20 },
        { schema: 'public', table: 'users', columnCount: 3, rowCount: 100 },
      ],
    },
    assertions: [
      {
        type: 'rows',
        name: 'public.users>=100',
        passed: true,
        expected: '>= 100',
        actual: 100,
        detail: 'public.users has 100 rows (expected >= 100)',
      },
    ],
    signing: {
      keyMode: 'provided',
      algorithm: 'Ed25519',
      publicKeyFingerprintSha256: fingerprint,
    },
  };
}

describe('canonicalizeJson', () => {
  it('produces identical output regardless of object key insertion order', () => {
    const objA = { z: 1, a: { d: true, b: [3, 2, 1], c: null }, m: 'hello' };
    const objB = { m: 'hello', a: { c: null, b: [3, 2, 1], d: true }, z: 1 };

    expect(canonicalizeJson(objA)).toBe(canonicalizeJson(objB));
    expect(canonicalizeJson(objA)).toBe('{"a":{"b":[3,2,1],"c":null,"d":true},"m":"hello","z":1}');
  });

  it('omits undefined object properties and normalizes -0 to 0', () => {
    const input = { b: undefined, a: -0, c: [1, undefined, 2] };
    expect(canonicalizeJson(input)).toBe('{"a":0,"c":[1,null,2]}');
  });

  it('rejects non-finite numbers', () => {
    expect(() => canonicalizeJson({ x: Number.NaN })).toThrow();
    expect(() => canonicalizeJson({ x: Number.POSITIVE_INFINITY })).toThrow();
  });
});

describe('Ed25519 signing and verification', () => {
  it('signs and verifies a report with a pinned public key', () => {
    const pair = generateEd25519KeyPair();
    const report = makeSampleReport(pair.publicKeyFingerprintSha256);
    const envelope = signReport(report, pair.privateKey, 'provided');

    expect(envelope.schemaVersion).toBe('1.0.0');
    expect(envelope.signature.algorithm).toBe('Ed25519');
    expect(envelope.signature.keyMode).toBe('provided');
    expect(envelope.signature.publicKeyFingerprintSha256).toBe(
      computePublicKeyFingerprint(pair.publicKeyPem),
    );

    const verified = verifySignedReport(envelope, pair.publicKeyPem);
    expect(verified.valid).toBe(true);
    expect(verified.usedPinnedKey).toBe(true);
    expect(verified.warning).toBeNull();
    expect(verified.errors).toEqual([]);
  });

  it('verifies against embedded public key with an explicit warning when --pubkey is omitted', () => {
    const pair = generateEd25519KeyPair();
    const report = makeSampleReport(pair.publicKeyFingerprintSha256);
    const envelope = signReport(report, pair.privateKey, 'ephemeral');

    const verified = verifySignedReport(envelope);
    expect(verified.valid).toBe(true);
    expect(verified.usedPinnedKey).toBe(false);
    expect(verified.warning).toContain('Verified against embedded public key');
    expect(verified.warning).toContain('--pubkey');
  });

  it('rejects a report when any report field is tampered', () => {
    const pair = generateEd25519KeyPair();
    const report = makeSampleReport(pair.publicKeyFingerprintSha256);
    const envelope = signReport(report, pair.privateKey, 'provided');

    const tampered = structuredClone(envelope);
    tampered.report.inventory.totalRows = 999999;

    const result = verifySignedReport(tampered, pair.publicKeyPem);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Payload SHA-256 mismatch'))).toBe(true);
    expect(result.errors.some((e) => e.includes('Ed25519 signature verification failed'))).toBe(true);
  });

  it('rejects a report verified against a different pinned public key', () => {
    const signerPair = generateEd25519KeyPair();
    const otherPair = generateEd25519KeyPair();
    const report = makeSampleReport(signerPair.publicKeyFingerprintSha256);
    const envelope = signReport(report, signerPair.privateKey, 'provided');

    const result = verifySignedReport(envelope, otherPair.publicKeyPem);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Public key mismatch'))).toBe(true);
  });

  it('rejects a report when signature bytes are corrupted', () => {
    const pair = generateEd25519KeyPair();
    const report = makeSampleReport(pair.publicKeyFingerprintSha256);
    const envelope = signReport(report, pair.privateKey, 'provided');

    const tampered = structuredClone(envelope);
    const sigBytes = Buffer.from(tampered.signature.valueBase64, 'base64');
    sigBytes[0] = (sigBytes[0] ?? 0) ^ 0xff;
    tampered.signature.valueBase64 = sigBytes.toString('base64');

    const result = verifySignedReport(tampered, pair.publicKeyPem);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Ed25519 signature verification failed'))).toBe(true);
  });

  it('throws ReportFormatError on malformed report envelopes', () => {
    expect(() => verifySignedReport(null)).toThrow(ReportFormatError);
    expect(() => verifySignedReport({ schemaVersion: '1.0.0' })).toThrow(ReportFormatError);
    expect(() => verifySignedReport({ schemaVersion: '1.0.0', report: {}, signature: {} })).toThrow(
      ReportFormatError,
    );
  });
});
