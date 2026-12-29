import { describe, expect, it } from 'vitest';
import {
  AssertionValidationError,
  evaluateRowAssertion,
  evaluateRtoTarget,
  evaluateSqlStdout,
  parseRowAssertion,
  parseSqlAssertion,
  sanitizeScalarValue,
} from '../../src/assertions.js';
import { generateEd25519KeyPair, verifySignedReport } from '../../src/crypto.js';
import { TableInventoryEntry } from '../../src/types.js';
import { buildAndSignVerificationReport } from '../../src/verify.js';

describe('parseRowAssertion', () => {
  it('parses table assertion with default public schema', () => {
    const parsed = parseRowAssertion('users>=100');
    expect(parsed).toEqual({
      raw: 'users>=100',
      schema: 'public',
      table: 'users',
      operator: '>=',
      expectedCount: 100,
    });
  });

  it('parses schema-qualified assertions and all supported operators', () => {
    expect(parseRowAssertion('billing.invoices==42')).toMatchObject({
      schema: 'billing',
      table: 'invoices',
      operator: '==',
      expectedCount: 42,
    });
    expect(parseRowAssertion('app.events > 0')).toMatchObject({
      schema: 'app',
      table: 'events',
      operator: '>',
      expectedCount: 0,
    });
    expect(parseRowAssertion('audit.logs <= 5000')).toMatchObject({
      schema: 'audit',
      table: 'logs',
      operator: '<=',
      expectedCount: 5000,
    });
    expect(parseRowAssertion('temp_rows < 10')).toMatchObject({
      schema: 'public',
      table: 'temp_rows',
      operator: '<',
      expectedCount: 10,
    });
    // Unquoted PostgreSQL identifiers fold ASCII uppercase to lowercase (P2)
    expect(parseRowAssertion('PUBLIC.Users>=5')).toMatchObject({
      schema: 'public',
      table: 'users',
      operator: '>=',
      expectedCount: 5,
    });
  });

  it('rejects SQL injection payloads and invalid identifiers', () => {
    const badSpecs = [
      'users; DROP TABLE users;-- >= 1',
      'public."users">=1',
      'users>=-5',
      '123invalid>=1',
      'a.b.c>=1',
      'users=10',
      'users>=abc',
      `${'a'.repeat(64)}>=1`,
    ];
    for (const spec of badSpecs) {
      expect(() => parseRowAssertion(spec)).toThrow(AssertionValidationError);
    }
  });
});

describe('evaluateRowAssertion', () => {
  const inventory: TableInventoryEntry[] = [
    { schema: 'public', table: 'users', columnCount: 4, rowCount: 100 },
    { schema: 'billing', table: 'invoices', columnCount: 6, rowCount: 25 },
  ];

  it('evaluates passing and failing operators accurately', () => {
    expect(evaluateRowAssertion(parseRowAssertion('users>=100'), inventory).passed).toBe(true);
    expect(evaluateRowAssertion(parseRowAssertion('users>100'), inventory).passed).toBe(false);
    expect(evaluateRowAssertion(parseRowAssertion('users==100'), inventory).passed).toBe(true);
    expect(evaluateRowAssertion(parseRowAssertion('billing.invoices<=25'), inventory).passed).toBe(true);
    expect(evaluateRowAssertion(parseRowAssertion('billing.invoices<25'), inventory).passed).toBe(false);
  });

  it('fails cleanly when table does not exist', () => {
    const res = evaluateRowAssertion(parseRowAssertion('public.missing>=1'), inventory);
    expect(res.passed).toBe(false);
    expect(res.actual).toBeNull();
    expect(res.detail).toContain('not found');
  });
});

describe('parseSqlAssertion & evaluateSqlStdout', () => {
  it('parses SQL assertions containing equals signs in WHERE clauses', () => {
    const parsed = parseSqlAssertion("active_admins=SELECT count(*) > 0 FROM users WHERE role = 'admin'");
    expect(parsed.name).toBe('active_admins');
    expect(parsed.sql).toBe("SELECT count(*) > 0 FROM users WHERE role = 'admin'");
  });

  it('rejects malformed SQL assertion specs', () => {
    expect(() => parseSqlAssertion('no_equals_sign')).toThrow(AssertionValidationError);
    expect(() => parseSqlAssertion('bad name=SELECT 1')).toThrow(AssertionValidationError);
    expect(() => parseSqlAssertion('empty_sql=   ')).toThrow(AssertionValidationError);
  });

  it('evaluates truthy and falsy query outputs correctly', () => {
    const spec = parseSqlAssertion('check=SELECT 1');
    expect(evaluateSqlStdout(spec, 't\n').passed).toBe(true);
    expect(evaluateSqlStdout(spec, 'true\n').passed).toBe(true);
    expect(evaluateSqlStdout(spec, '1\n').passed).toBe(true);
    expect(evaluateSqlStdout(spec, '42\textra_col\n').passed).toBe(true);

    expect(evaluateSqlStdout(spec, 'f\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, 'false\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '0\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '0.00\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '').passed).toBe(false);
  });

  it('handles leading-NULL multi-row, scientific zero, NaN/Infinity, and arbitrary-precision numeric (BC-FZ-08)', () => {
    const spec = parseSqlAssertion('check=SELECT 1');

    // 1. Leading NULL / empty first row must evaluate row 1 as falsy (never fall through to row 2)
    expect(evaluateSqlStdout(spec, '\n1\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '\r\n1\r\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '\tsecond_col\n1\n').passed).toBe(false);
    expect(evaluateSqlStdout(spec, '   \n1\n').passed).toBe(false);

    // 2. Scientific notation zeros must fail
    for (const sciZero of ['0e0\n', '0.0E+5\n', '-0e0\n', '+0.000e-12\n', '0e1000\n', '-0.0\n']) {
      expect(evaluateSqlStdout(spec, sciZero).passed).toBe(false);
    }

    // 3. NaN and non-finite IEEE float literals must fail
    for (const nonFinite of ['NaN\n', 'nan\n', '+NaN\n', '-NaN\n', 'Infinity\n', '-Infinity\n', '+Infinity\n']) {
      expect(evaluateSqlStdout(spec, nonFinite).passed).toBe(false);
    }

    // 4. Arbitrary-precision non-zero PostgreSQL numeric values must pass without IEEE-754 overflow/underflow
    const hugePositive = `1${'0'.repeat(309)}\n`;
    const hugeNegative = `-1${'0'.repeat(309)}\n`;
    const tinySci = '1e-500\n';
    const highPrecisionDecimal = '0.0000000000000000000000000000000001\n';
    expect(evaluateSqlStdout(spec, hugePositive).passed).toBe(true);
    expect(evaluateSqlStdout(spec, hugeNegative).passed).toBe(true);
    expect(evaluateSqlStdout(spec, tinySci).passed).toBe(true);
    expect(evaluateSqlStdout(spec, highPrecisionDecimal).passed).toBe(true);
    expect(evaluateSqlStdout(spec, '1e309\n').passed).toBe(true);
    expect(evaluateSqlStdout(spec, '-42.5\n').passed).toBe(true);
  });

  it('hardens sanitizeScalarValue with surrogate-pair-safe truncation and strips BiDi/ANSI/NUL controls (P2)', () => {
    // Strip BiDi controls, ANSI CSI/OSC/nF-ESC escapes, and NUL bytes (BC-29R2-P2-2)
    const dirty = '\x1b[31m\x1b]0;title\x07\x1b(B\x1b(0\x1b#8ok\u202e\u2066\x00value\u2069\x1b[0m';
    expect(sanitizeScalarValue(dirty)).toBe('okvalue');

    // Surrogate-pair-safe truncation: 60 ASCII chars + 2-code-unit emoji + extra chars
    // Naive slice(0, 61) would split the emoji and emit a lone high surrogate!
    const withSurrogateAtBoundary = `${'a'.repeat(60)}\u{1F600}trailing_text`;
    const truncated = sanitizeScalarValue(withSurrogateAtBoundary);
    expect(truncated).toBe(`${'a'.repeat(60)}...`);
    expect(truncated.length).toBeLessThanOrEqual(64);
    // Verify no lone surrogate code units exist
    for (let i = 0; i < truncated.length; i++) {
      const code = truncated.charCodeAt(i);
      expect(code >= 0xd800 && code <= 0xdfff).toBe(false);
    }

    // Emoji strictly before boundary is preserved intact
    const withEarlyEmoji = `${'a'.repeat(58)}\u{1F600}bbbbb`;
    const kept = sanitizeScalarValue(withEarlyEmoji);
    expect(kept).toBe(`${'a'.repeat(58)}\u{1F600}b...`);

    // Lone UTF-16 surrogates anywhere in the string are stripped cleanly
    expect(sanitizeScalarValue('abc\uD800def\uDC00ghi')).toBe('abcdefghi');
    expect(sanitizeScalarValue('\uDC00leading\uD800')).toBe('leading');
  });
});

describe('RTO target threshold (--rto-target-seconds)', () => {
  it('evaluates null, within-target, boundary, and exceeded-target RTOs', () => {
    expect(evaluateRtoTarget(2500, null)).toEqual({ rtoTargetMs: null, rtoWithinTarget: null });
    expect(evaluateRtoTarget(2500, 5)).toEqual({ rtoTargetMs: 5000, rtoWithinTarget: true });
    expect(evaluateRtoTarget(5000, 5)).toEqual({ rtoTargetMs: 5000, rtoWithinTarget: true });
    expect(evaluateRtoTarget(5001, 5)).toEqual({ rtoTargetMs: 5000, rtoWithinTarget: false });
    expect(() => evaluateRtoTarget(1000, 1e308)).toThrow(AssertionValidationError);
    expect(() => evaluateRtoTarget(1000, 1e-9)).toThrow(AssertionValidationError);
  });

  it('marks signed report PASS when measured RTO is within target and FAIL when exceeded', () => {
    const pair = generateEd25519KeyPair();

    const baseInput = {
      drillId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      timestampUtc: '2026-12-27T12:00:00.000Z',
      label: 'prod-rds',
      frameworks: ['SOC2-A1.2'],
      backup: {
        fileName: 'prod.dump',
        sizeBytes: 1024,
        sha256: 'b'.repeat(64),
        detectedFormat: 'custom' as const,
        formatUsed: 'custom' as const,
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      restore: {
        success: true,
        exitCode: 0,
        errorSummary: null,
      },
      tables: [{ schema: 'public', table: 'users', columnCount: 3, rowCount: 10 }],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided' as const,
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    };

    const passEnvelope = buildAndSignVerificationReport({
      ...baseInput,
      timing: {
        bootDurationMs: 1000,
        restoreDurationMs: 500,
        verificationDurationMs: 200,
        rtoMs: 1700,
        rtoTargetSeconds: 5,
      },
    });
    expect(passEnvelope.report.status).toBe('PASS');
    expect(passEnvelope.report.timing.rtoTargetMs).toBe(5000);
    expect(passEnvelope.report.timing.rtoWithinTarget).toBe(true);
    expect(verifySignedReport(passEnvelope, pair.publicKeyPem).valid).toBe(true);

    const failEnvelope = buildAndSignVerificationReport({
      ...baseInput,
      timing: {
        bootDurationMs: 4000,
        restoreDurationMs: 3000,
        verificationDurationMs: 500,
        rtoMs: 7500,
        rtoTargetSeconds: 5,
      },
    });
    expect(failEnvelope.report.status).toBe('FAIL');
    expect(failEnvelope.report.timing.rtoTargetMs).toBe(5000);
    expect(failEnvelope.report.timing.rtoWithinTarget).toBe(false);
    expect(failEnvelope.report.assertions.some((a) => a.type === 'rto' && !a.passed)).toBe(true);
    // Failure report is still cryptographically valid
    expect(verifySignedReport(failEnvelope, pair.publicKeyPem).valid).toBe(true);
  });
});
