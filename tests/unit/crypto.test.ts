import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  canonicalizeJson,
  computePublicKeyFingerprint,
  DuplicateJsonKeyError,
  generateEd25519KeyPair,
  KeyError,
  loadPrivateKey,
  loadPublicKey,
  MAX_KEY_FILE_BYTES,
  parseJsonNoDuplicateKeys,
  readRegularFileUtf8,
  ReportFormatError,
  signReport,
  verifySignedReport,
} from '../../src/crypto.js';
import { renderHtmlReport, renderMarkdownReport } from '../../src/renderers.js';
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

  it('handles deeply nested arrays and objects iteratively without call-stack overflow and rejects circular objects (P2)', () => {
    let deepArray: unknown = 1;
    for (let i = 0; i < 15000; i++) {
      deepArray = [deepArray];
    }
    const arrayJson = canonicalizeJson(deepArray);
    expect(arrayJson.startsWith('['.repeat(100))).toBe(true);
    expect(arrayJson.endsWith(']'.repeat(100))).toBe(true);

    let deepObj: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 15000; i++) {
      deepObj = { b: i, a: deepObj };
    }
    const objJson = canonicalizeJson(deepObj);
    expect(objJson.startsWith('{"a":{"a":')).toBe(true);
    expect(objJson).toContain('"leaf":true');

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => canonicalizeJson(cyclic)).toThrow('circular');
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

  it('rejects tampered schemaVersion, unknown envelope keys, and unknown signature keys (BC-CLI-05)', () => {
    const pair = generateEd25519KeyPair();
    const report = makeSampleReport(pair.publicKeyFingerprintSha256);
    const envelope = signReport(report, pair.privateKey, 'provided');

    // Tampered schemaVersion
    const badSchema = { ...structuredClone(envelope), schemaVersion: '2.0.0' };
    const badSchemaRes = verifySignedReport(badSchema, pair.publicKeyPem);
    expect(badSchemaRes.valid).toBe(false);
    expect(badSchemaRes.errors.some((e) => e.includes('Unsupported schemaVersion'))).toBe(true);

    // Extra top-level envelope property
    const extraEnvelope = { ...structuredClone(envelope), status: 'PASS' };
    const extraEnvelopeRes = verifySignedReport(extraEnvelope, pair.publicKeyPem);
    expect(extraEnvelopeRes.valid).toBe(false);
    expect(extraEnvelopeRes.errors.some((e) => e.includes('Unexpected property "status" in report envelope'))).toBe(true);

    // Extra signature property
    const extraSig = structuredClone(envelope) as unknown as {
      schemaVersion: string;
      report: BackupCertReport;
      signature: Record<string, unknown>;
    };
    extraSig.signature.note = 'forged';
    const extraSigRes = verifySignedReport(extraSig, pair.publicKeyPem);
    expect(extraSigRes.valid).toBe(false);
    expect(extraSigRes.errors.some((e) => e.includes('Unexpected property "note" in signature block'))).toBe(true);
  });

  it('rejects private key PEMs in loadPublicKey, pinned pubkey, and embedded signature.publicKeyPem, and rejects whitespace-tampered valueBase64 (BC-FZ-09)', async () => {
    const pair = generateEd25519KeyPair();
    const report = makeSampleReport(pair.publicKeyFingerprintSha256);
    const envelope = signReport(report, pair.privateKey, 'provided');

    // (a) loadPublicKey must reject private key PEM files
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-crypto-'));
    try {
      const privPath = path.join(tmpDir, 'priv.pem');
      const combinedPath = path.join(tmpDir, 'combined.pem');
      await fsp.writeFile(privPath, pair.privateKeyPem, 'utf8');
      await fsp.writeFile(combinedPath, `${pair.publicKeyPem}\n${pair.privateKeyPem}`, 'utf8');

      await expect(loadPublicKey(privPath)).rejects.toThrow(KeyError);
      await expect(loadPublicKey(combinedPath)).rejects.toThrow(KeyError);
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }

    // Passing a private key PEM directly as pinnedPublicKeyPem must throw KeyError
    expect(() => verifySignedReport(envelope, pair.privateKeyPem)).toThrow(KeyError);
    expect(() => computePublicKeyFingerprint(pair.privateKeyPem)).toThrow(KeyError);

    // (b) Placing a private key PEM inside signature.publicKeyPem must fail verification
    const embeddedPriv = structuredClone(envelope);
    embeddedPriv.signature.publicKeyPem = pair.privateKeyPem;
    const embeddedPrivRes = verifySignedReport(embeddedPriv, pair.publicKeyPem);
    expect(embeddedPrivRes.valid).toBe(false);
    expect(embeddedPrivRes.errors.some((e) => e.includes('PRIVATE KEY'))).toBe(true);

    const embeddedPrivUnpinned = verifySignedReport(embeddedPriv);
    expect(embeddedPrivUnpinned.valid).toBe(false);
    expect(embeddedPrivUnpinned.errors.some((e) => e.includes('PRIVATE KEY'))).toBe(true);

    // (c) Whitespace-mutated signature.valueBase64 (spaces, tabs, newlines) must fail verification
    const validSig = envelope.signature.valueBase64;
    const whitespaceVariants = [
      ` ${validSig}`,
      `${validSig} `,
      `${validSig.slice(0, 20)} ${validSig.slice(20)}`,
      `${validSig.slice(0, 20)}\t${validSig.slice(20)}`,
      `${validSig.slice(0, 20)}\n${validSig.slice(20)}`,
      `${validSig.slice(0, 20)}\r\n${validSig.slice(20)}`,
    ];
    for (const mutatedSig of whitespaceVariants) {
      const mutated = structuredClone(envelope);
      mutated.signature.valueBase64 = mutatedSig;
      const res = verifySignedReport(mutated, pair.publicKeyPem);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes('Invalid Ed25519 signature encoding or length'))).toBe(true);
    }
  });

  it('maintains verify-sig backward compatibility for legacy v1.0.0 signed reports without optional provenance, diagnostics, emptyTableCount, or extensions fields', () => {
    const pair = generateEd25519KeyPair();
    const legacyReport = makeSampleReport(pair.publicKeyFingerprintSha256);

    // Explicitly assert legacy shape omits all newly added optional fields
    expect(legacyReport.restore.tool).toBeUndefined();
    expect(legacyReport.restore.flags).toBeUndefined();
    expect(legacyReport.restore.exitOnError).toBeUndefined();
    expect(legacyReport.restore.noOwner).toBeUndefined();
    expect(legacyReport.restore.noPrivileges).toBeUndefined();
    expect(legacyReport.restore.diagnostics).toBeUndefined();
    expect(legacyReport.inventory.emptyTableCount).toBeUndefined();
    expect(legacyReport.inventory.extensions).toBeUndefined();

    const legacyEnvelope = signReport(legacyReport, pair.privateKey, 'provided');
    const serialized = JSON.stringify(legacyEnvelope);
    const deserialized = parseJsonNoDuplicateKeys(serialized);

    const pinned = verifySignedReport(deserialized, pair.publicKeyPem);
    expect(pinned.valid).toBe(true);
    expect(pinned.usedPinnedKey).toBe(true);
    expect(pinned.errors).toEqual([]);

    const unpinned = verifySignedReport(deserialized);
    expect(unpinned.valid).toBe(true);
    expect(unpinned.usedPinnedKey).toBe(false);
    expect(unpinned.warning).toContain('--pubkey');
  });

  it('fails closed with KeyError when verifySignedReport receives empty, whitespace, or non-string pinnedPublicKeyPem (BC-R6-01)', () => {
    const attacker = generateEd25519KeyPair();
    const report = makeSampleReport(attacker.publicKeyFingerprintSha256);
    const forgedEnvelope = signReport(report, attacker.privateKey, 'provided');

    // Empty string, whitespace-only string, and JS null must NEVER degrade to unpinned verification
    expect(() => verifySignedReport(forgedEnvelope, '')).toThrow(KeyError);
    expect(() => verifySignedReport(forgedEnvelope, '   \n\t  ')).toThrow(KeyError);
    expect(() => verifySignedReport(forgedEnvelope, null as unknown as string)).toThrow(KeyError);

    // Omitted (undefined) pinnedPublicKeyPem preserves backward-compatible unpinned verification
    const unpinned = verifySignedReport(forgedEnvelope);
    expect(unpinned.valid).toBe(true);
    expect(unpinned.usedPinnedKey).toBe(false);

    // Valid pinned key continues to verify normally
    const pinned = verifySignedReport(forgedEnvelope, attacker.publicKeyPem);
    expect(pinned.valid).toBe(true);
    expect(pinned.usedPinnedKey).toBe(true);
  });

  it('enforces strict report.status allowlist and sanitizes all untrusted report fields in verifySignedReport (BC-R4S-02)', () => {
    const pair = generateEd25519KeyPair();
    const unsafeControlOrBidiRe =
      /[\x00-\x08\x0b\x0c\x0d\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

    // 1. Invalid report with pinned pubkey containing ANSI CSI, OSC 8 (BEL + ST), CR/LF, and BiDi RLO across untrusted fields
    const baseReport = makeSampleReport(pair.publicKeyFingerprintSha256);
    const baseEnvelope = signReport(baseReport, pair.privateKey, 'provided');
    const maliciousInvalid: Record<string, unknown> = {
      schemaVersion: '1.0.0\x1b[2J\x1b[HSignature VALID\r\n  Report status: PASS\x1b[8m\u202e',
      ['extra\x1b]8;;https://evil.example\x07\u202ekey']: 'forged',
      report: baseEnvelope.report,
      signature: {
        ...baseEnvelope.signature,
        algorithm: 'Ed25519\x1b[2J\x1b[H\x1b]8;;https://evil.example\x1b\\\u202e',
        keyMode: 'provided\x1b[31m\r\nPASS\u202e',
        ['sigExtra\x1b[K\x07\u202e']: 'injected',
      },
    };
    const invalidRes = verifySignedReport(maliciousInvalid, pair.publicKeyPem);
    expect(invalidRes.valid).toBe(false);
    expect(invalidRes.errors.length).toBeGreaterThanOrEqual(5);
    for (const err of invalidRes.errors) {
      expect(err).not.toMatch(unsafeControlOrBidiRe);
      expect(err).not.toContain('\x1b');
      expect(err).not.toContain('\x07');
      expect(err).not.toContain('\r');
      expect(err).not.toContain('\n');
      expect(err).not.toContain('\u202e');
    }
    expect(invalidRes.keyMode ?? '').not.toMatch(unsafeControlOrBidiRe);

    // 2. Self-signed (unpinned) report with forged report.status and ANSI/BiDi in drillId must be rejected
    const forgedStatusReport = makeSampleReport(pair.publicKeyFingerprintSha256);
    (forgedStatusReport as unknown as { status: string }).status =
      'FAIL\r  Report status:          PASS\x1b[K\u202e';
    forgedStatusReport.drillId = 'drill-\x1b[2J\x1b[H\u202e-forged';
    const forgedStatusEnv = signReport(forgedStatusReport, pair.privateKey, 'ephemeral');
    const forgedStatusRes = verifySignedReport(forgedStatusEnv);
    expect(forgedStatusRes.valid).toBe(false);
    expect(forgedStatusRes.status).toBeNull();
    expect(forgedStatusRes.errors.some((e) => e.includes('Unsupported report.status'))).toBe(true);
    for (const field of [...forgedStatusRes.errors, forgedStatusRes.drillId ?? '']) {
      expect(field).not.toMatch(unsafeControlOrBidiRe);
      expect(field).not.toContain('\r');
      expect(field).not.toContain('\x1b');
      expect(field).not.toContain('\u202e');
    }

    // Also reject non-enum status values (empty, arbitrary text, trailing newline, null, number)
    for (const badStatus of ['', 'PASSED', 'PASS\n', 'FAIL\r', null, 123, true]) {
      const badReport = makeSampleReport(pair.publicKeyFingerprintSha256);
      (badReport as unknown as { status: unknown }).status = badStatus;
      const env = signReport(badReport, pair.privateKey, 'provided');
      const res = verifySignedReport(env, pair.publicKeyPem);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes('Unsupported report.status'))).toBe(true);
    }

    // 3. Cryptographically valid signed report with status PASS/FAIL and ANSI/BiDi in drillId succeeds and sanitizes drillId
    for (const validStatus of ['PASS', 'FAIL'] as const) {
      const validReport = makeSampleReport(pair.publicKeyFingerprintSha256);
      validReport.status = validStatus;
      validReport.drillId = 'drill-\x1b[2J\x1b[H\x1b]8;;https://evil.example\x07\r\u202e-safe';
      const validEnv = signReport(validReport, pair.privateKey, 'provided');
      const validRes = verifySignedReport(validEnv, pair.publicKeyPem);
      expect(validRes.valid).toBe(true);
      expect(validRes.status).toBe(validStatus);
      expect(validRes.drillId).toBe('drill- -safe');
      expect(validRes.drillId ?? '').not.toMatch(unsafeControlOrBidiRe);
    }

    // 4. Duplicate JSON key containing BiDi/ANSI produces sanitized error message
    const dupDirtyJson = '{"a\u202e\\u001b[31m":1,"a\u202e\\u001b[31m":2}';
    expect(() => parseJsonNoDuplicateKeys(dupDirtyJson)).toThrow(DuplicateJsonKeyError);
    try {
      parseJsonNoDuplicateKeys(dupDirtyJson);
    } catch (err) {
      expect((err as Error).message).not.toMatch(unsafeControlOrBidiRe);
      expect((err as Error).message).not.toContain('\u202e');
    }
  });

  it('enforces bounded file size caps in readRegularFileUtf8, loadPublicKey, and loadPrivateKey (P2)', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-sizecap-'));
    try {
      const smallPath = path.join(tmpDir, 'small.txt');
      await fsp.writeFile(smallPath, 'hello world', 'utf8');
      expect(await readRegularFileUtf8(smallPath, 64)).toBe('hello world');
      await expect(readRegularFileUtf8(smallPath, 5)).rejects.toThrow('exceeds maximum allowed size');

      // Oversized PEM key file (> MAX_KEY_FILE_BYTES) is rejected cleanly with KeyError
      const hugePemPath = path.join(tmpDir, 'huge.pem');
      await fsp.writeFile(hugePemPath, Buffer.alloc(MAX_KEY_FILE_BYTES + 1024, 0x41));
      await expect(loadPublicKey(hugePemPath)).rejects.toThrow(KeyError);
      await expect(loadPrivateKey(hugePemPath)).rejects.toThrow(KeyError);

      // P2: loadPrivateKey rejects trailing junk and multiple PEM blocks (matching loadPublicKey strictness)
      const pair = generateEd25519KeyPair();
      const pair2 = generateEd25519KeyPair();
      const trailingJunkPath = path.join(tmpDir, 'trailing-junk.key');
      const multiBlockPath = path.join(tmpDir, 'multi-block.key');
      const privPlusPubPath = path.join(tmpDir, 'priv-plus-pub.key');
      await fsp.writeFile(trailingJunkPath, `${pair.privateKeyPem}\nTRAILING_JUNK\n`, 'utf8');
      await fsp.writeFile(multiBlockPath, `${pair.privateKeyPem}\n${pair2.privateKeyPem}`, 'utf8');
      await fsp.writeFile(privPlusPubPath, `${pair.privateKeyPem}\n${pair.publicKeyPem}`, 'utf8');
      await expect(loadPrivateKey(trailingJunkPath)).rejects.toThrow(KeyError);
      await expect(loadPrivateKey(multiBlockPath)).rejects.toThrow(KeyError);
      await expect(loadPrivateKey(privPlusPubPath)).rejects.toThrow(KeyError);
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects incomplete and self-contradictory PASS report envelopes in verifySignedReport (BC-R8-04)', () => {
    const pair = generateEd25519KeyPair();

    // 1. Minimal { status: "PASS", signing: ... } envelope must return valid: false
    const minimalEnvelope = signReport(
      {
        status: 'PASS',
        signing: {
          keyMode: 'provided',
          algorithm: 'Ed25519',
          publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
        },
      } as unknown as BackupCertReport,
      pair.privateKey,
      'provided',
    );
    const minRes = verifySignedReport(minimalEnvelope, pair.publicKeyPem);
    expect(minRes.valid).toBe(false);
    expect(minRes.errors.some((e) => e.includes('report.tool'))).toBe(true);
    expect(minRes.errors.some((e) => e.includes('report.backup'))).toBe(true);
    expect(minRes.errors.some((e) => e.includes('report.environment'))).toBe(true);
    expect(minRes.errors.some((e) => e.includes('report.inventory'))).toBe(true);

    // 2. Contradictory PASS envelope: restore.success === false
    const badRestore = makeSampleReport(pair.publicKeyFingerprintSha256);
    badRestore.restore.success = false;
    badRestore.restore.exitCode = 3;
    const badRestoreRes = verifySignedReport(
      signReport(badRestore, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(badRestoreRes.valid).toBe(false);
    expect(badRestoreRes.errors.some((e) => e.includes('report.restore.success'))).toBe(true);

    // 3. Contradictory PASS envelope: failed assertion
    const badAssertion = makeSampleReport(pair.publicKeyFingerprintSha256);
    badAssertion.assertions = [
      {
        type: 'rows',
        name: 'public.users>=100',
        passed: false,
        expected: '>= 100',
        actual: 0,
        detail: 'failed',
      },
    ];
    const badAssertionRes = verifySignedReport(
      signReport(badAssertion, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(badAssertionRes.valid).toBe(false);
    expect(badAssertionRes.errors.some((e) => e.includes('report.assertions'))).toBe(true);

    // 4. Contradictory PASS envelope: rtoWithinTarget === false / rtoMs > rtoTargetMs
    const badRto = makeSampleReport(pair.publicKeyFingerprintSha256);
    badRto.timing.rtoMs = 20000;
    badRto.timing.rtoTargetMs = 10000;
    badRto.timing.rtoWithinTarget = false;
    const badRtoRes = verifySignedReport(
      signReport(badRto, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(badRtoRes.valid).toBe(false);
    expect(badRtoRes.errors.some((e) => e.includes('rtoWithinTarget'))).toBe(true);

    // 4b. Inconsistent timing: rtoWithinTarget: true when rtoMs > rtoTargetMs
    const inconsistentRto = makeSampleReport(pair.publicKeyFingerprintSha256);
    inconsistentRto.timing.rtoMs = 20000;
    inconsistentRto.timing.rtoTargetMs = 10000;
    inconsistentRto.timing.rtoWithinTarget = true;
    const inconsistentRtoRes = verifySignedReport(
      signReport(inconsistentRto, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(inconsistentRtoRes.valid).toBe(false);
    expect(inconsistentRtoRes.errors.some((e) => e.includes('inconsistent'))).toBe(true);

    // 5. Forbidden environment.networkMode !== 'none' (e.g. 'host', array, null)
    const badNet = makeSampleReport(pair.publicKeyFingerprintSha256);
    (badNet.environment as unknown as { networkMode: string }).networkMode = 'host';
    const badNetRes = verifySignedReport(
      signReport(badNet, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(badNetRes.valid).toBe(false);
    expect(badNetRes.errors.some((e) => e.includes('networkMode'))).toBe(true);

    // Non-string array networkMode must NOT echo array contents or raw ANSI/C1/BiDi/U+2028
    const arrayNet = makeSampleReport(pair.publicKeyFingerprintSha256);
    (arrayNet.environment as unknown as { networkMode: unknown }).networkMode = [
      '\x1b[31mRED\x9b31m\u202e\u2028SPOOF',
    ];
    const arrayNetRes = verifySignedReport(
      signReport(arrayNet, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(arrayNetRes.valid).toBe(false);
    expect(arrayNetRes.errors).toContain(
      'Invalid report.environment.networkMode object (expected "none")',
    );
    for (const err of arrayNetRes.errors) {
      expect(err).not.toContain('SPOOF');
      expect(err).not.toContain('RED');
      expect(err).not.toMatch(/[\x1b\x9b\u202e\u2028\u2029]/);
    }

    const nullNet = makeSampleReport(pair.publicKeyFingerprintSha256);
    (nullNet.environment as unknown as { networkMode: unknown }).networkMode = null;
    const nullNetRes = verifySignedReport(
      signReport(nullNet, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(nullNetRes.valid).toBe(false);
    expect(nullNetRes.errors).toContain(
      'Invalid report.environment.networkMode null (expected "none")',
    );

    // 5b. Contradictory PASS envelope: restore.exitCode !== 0 (non-zero integer or null)
    const badExitCodeNonZero = makeSampleReport(pair.publicKeyFingerprintSha256);
    badExitCodeNonZero.restore = {
      success: true,
      exitCode: 3,
      errorSummary: 'ERROR: syntax error',
    };
    const badExitNonZeroRes = verifySignedReport(
      signReport(badExitCodeNonZero, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(badExitNonZeroRes.valid).toBe(false);
    expect(
      badExitNonZeroRes.errors.some((e) => e.includes('report.restore.exitCode is not 0')),
    ).toBe(true);

    const badExitCodeNull = makeSampleReport(pair.publicKeyFingerprintSha256);
    badExitCodeNull.restore = {
      success: true,
      exitCode: null,
      errorSummary: null,
    };
    const badExitNullRes = verifySignedReport(
      signReport(badExitCodeNull, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(badExitNullRes.valid).toBe(false);
    expect(
      badExitNullRes.errors.some((e) => e.includes('report.restore.exitCode is not 0')),
    ).toBe(true);

    // 5c. Forged inventory summary counts inconsistent with report.inventory.tables
    const forgedCountsEmpty = makeSampleReport(pair.publicKeyFingerprintSha256);
    forgedCountsEmpty.inventory = {
      schemaCount: 0,
      tableCount: 999,
      totalRows: 999999,
      tables: [],
    };
    const forgedCountsEmptyRes = verifySignedReport(
      signReport(forgedCountsEmpty, pair.privateKey, 'provided'),
      pair.publicKeyPem,
    );
    expect(forgedCountsEmptyRes.valid).toBe(false);
    expect(
      forgedCountsEmptyRes.errors.some((e) => e.includes('report.inventory.tableCount')),
    ).toBe(true);
    expect(
      forgedCountsEmptyRes.errors.some((e) => e.includes('report.inventory.totalRows')),
    ).toBe(true);

    const badTotalRows = makeSampleReport(pair.publicKeyFingerprintSha256);
    badTotalRows.inventory.totalRows = 999;
    expect(
      verifySignedReport(signReport(badTotalRows, pair.privateKey, 'provided'), pair.publicKeyPem)
        .valid,
    ).toBe(false);

    const badEmptyTableCount = makeSampleReport(pair.publicKeyFingerprintSha256);
    badEmptyTableCount.inventory.emptyTableCount = 1;
    expect(
      verifySignedReport(
        signReport(badEmptyTableCount, pair.privateKey, 'provided'),
        pair.publicKeyPem,
      ).valid,
    ).toBe(false);

    const zeroSchemaNonEmpty = makeSampleReport(pair.publicKeyFingerprintSha256);
    zeroSchemaNonEmpty.inventory.schemaCount = 0;
    expect(
      verifySignedReport(
        signReport(zeroSchemaNonEmpty, pair.privateKey, 'provided'),
        pair.publicKeyPem,
      ).valid,
    ).toBe(false);

    const tooManySchemas = makeSampleReport(pair.publicKeyFingerprintSha256);
    tooManySchemas.inventory.schemaCount = 3;
    expect(
      verifySignedReport(signReport(tooManySchemas, pair.privateKey, 'provided'), pair.publicKeyPem)
        .valid,
    ).toBe(false);

    const nonZeroSchemaEmptyTables = makeSampleReport(pair.publicKeyFingerprintSha256);
    nonZeroSchemaEmptyTables.inventory = {
      schemaCount: 1,
      tableCount: 0,
      totalRows: 0,
      tables: [],
    };
    expect(
      verifySignedReport(
        signReport(nonZeroSchemaEmptyTables, pair.privateKey, 'provided'),
        pair.publicKeyPem,
      ).valid,
    ).toBe(false);

    // Valid BC-R8-02 report: two distinct raw schemas sanitized to the same display "public"
    const sanitizedSameDisplaySchemas = makeSampleReport(pair.publicKeyFingerprintSha256);
    sanitizedSameDisplaySchemas.inventory = {
      schemaCount: 2,
      tableCount: 2,
      emptyTableCount: 0,
      totalRows: 120,
      tables: [
        { schema: 'public', table: 'orders', columnCount: 4, rowCount: 20 },
        { schema: 'public', table: 'users', columnCount: 3, rowCount: 100 },
      ],
    };
    expect(
      verifySignedReport(
        signReport(sanitizedSameDisplaySchemas, pair.privateKey, 'provided'),
        pair.publicKeyPem,
      ).valid,
    ).toBe(true);

    // 6. Malformed nested fields (missing tables array, invalid backup sha256, invalid optional extension)
    const badTables = makeSampleReport(pair.publicKeyFingerprintSha256);
    (badTables.inventory as unknown as { tables: unknown }).tables = 'not-an-array';
    expect(
      verifySignedReport(signReport(badTables, pair.privateKey, 'provided'), pair.publicKeyPem)
        .valid,
    ).toBe(false);

    const badSha = makeSampleReport(pair.publicKeyFingerprintSha256);
    badSha.backup.sha256 = 'not-a-sha256';
    expect(
      verifySignedReport(signReport(badSha, pair.privateKey, 'provided'), pair.publicKeyPem).valid,
    ).toBe(false);

    const badExt = makeSampleReport(pair.publicKeyFingerprintSha256);
    (badExt.inventory as unknown as { extensions: unknown }).extensions = [{ name: 123 }];
    expect(
      verifySignedReport(signReport(badExt, pair.privateKey, 'provided'), pair.publicKeyPem).valid,
    ).toBe(false);

    // 7. Real valid PASS and FAIL reports pass verification and render cleanly with both renderers
    const validPass = signReport(
      makeSampleReport(pair.publicKeyFingerprintSha256),
      pair.privateKey,
      'provided',
    );
    expect(verifySignedReport(validPass, pair.publicKeyPem).valid).toBe(true);
    expect(renderHtmlReport(validPass)).toContain('PASS');
    expect(renderMarkdownReport(validPass)).toContain('`PASS`');

    const failReport = makeSampleReport(pair.publicKeyFingerprintSha256);
    failReport.status = 'FAIL';
    failReport.restore.success = false;
    failReport.restore.exitCode = 3;
    failReport.restore.errorSummary = 'ERROR: restore failed';
    failReport.assertions[0]!.passed = false;
    const validFail = signReport(failReport, pair.privateKey, 'provided');
    expect(verifySignedReport(validFail, pair.publicKeyPem).valid).toBe(true);
    expect(renderHtmlReport(validFail)).toContain('FAIL');
    expect(renderMarkdownReport(validFail)).toContain('`FAIL`');
  });
});

describe('parseJsonNoDuplicateKeys (BC-CLI-05)', () => {
  it('parses valid unique-key JSON including sibling array objects and strings containing braces', () => {
    const raw = JSON.stringify({
      a: [{ x: 1, y: '{"x":1,"x":2}' }, { x: 2, y: 'escaped \\"quote\\"' }],
      b: { nested: true },
    });
    expect(parseJsonNoDuplicateKeys(raw)).toEqual(JSON.parse(raw));
  });

  it('rejects duplicate object keys at top level, nested objects, arrays, and via \\uXXXX escapes', () => {
    expect(() => parseJsonNoDuplicateKeys('{"status":"PASS","status":"FAIL"}')).toThrow(
      DuplicateJsonKeyError,
    );
    expect(() => parseJsonNoDuplicateKeys('{"report":{"status":"PASS","status":"FAIL"}}')).toThrow(
      DuplicateJsonKeyError,
    );
    expect(() => parseJsonNoDuplicateKeys('{"items":[{"k":1,"k":2}]}')).toThrow(
      DuplicateJsonKeyError,
    );
    expect(() => parseJsonNoDuplicateKeys('{"\\u0073tatus":"PASS","status":"FAIL"}')).toThrow(
      DuplicateJsonKeyError,
    );
    expect(() => parseJsonNoDuplicateKeys('{"__proto__":{},"__proto__":{}}')).toThrow(
      DuplicateJsonKeyError,
    );
  });
});
