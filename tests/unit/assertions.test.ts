import { describe, expect, it } from 'vitest';
import {
  AssertionValidationError,
  evaluateRowAssertion,
  evaluateRtoTarget,
  evaluateSqlStdout,
  parseRowAssertion,
  parseSqlAssertion,
  sanitizeScalarValue,
  validateReadOnlyAssertionSql,
} from '../../src/assertions.js';
import { generateEd25519KeyPair, verifySignedReport } from '../../src/crypto.js';
import { parseRestoredInventoryJson } from '../../src/docker.js';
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

  it('prevents ANSI/BiDi inventory alias/shadow bypass of --assert-rows and counts distinct raw schemas (BC-R8-02)', () => {
    // 1. Shadowed real table: public."\x1b[31musers" (500 rows) must NOT shadow public.users (0 rows)
    const shadowed = parseRestoredInventoryJson(
      JSON.stringify([
        { schema_name: 'public', table_name: '\x1b[31musers', column_count: 1, row_count: 500 },
        { schema_name: 'public', table_name: 'users', column_count: 1, row_count: 0 },
      ]),
    );
    const shadowedRes = evaluateRowAssertion(parseRowAssertion('users>=100'), shadowed);
    expect(shadowedRes.passed).toBe(false);
    expect(shadowedRes.actual).toBe(0);

    // 2. Missing target aliased via BiDi control: public."\u202eusers" (500 rows) must NOT match public.users
    const aliased = parseRestoredInventoryJson(
      JSON.stringify([
        { schema_name: 'public', table_name: '\u202eusers', column_count: 1, row_count: 500 },
      ]),
    );
    const aliasedRes = evaluateRowAssertion(parseRowAssertion('users>=100'), aliased);
    expect(aliasedRes.passed).toBe(false);
    expect(aliasedRes.actual).toBeNull();

    // 3. Distinct raw schemas with ANSI/BiDi differences count separately in schemaCount,
    //    while serialized report.inventory.tables omits internal rawSchema/rawTable keys
    const multiSchema = parseRestoredInventoryJson(
      JSON.stringify([
        { schema_name: 'public', table_name: 't1', column_count: 1, row_count: 1 },
        { schema_name: 'public\x1b[31m', table_name: 't2', column_count: 1, row_count: 2 },
        { schema_name: 'public\u202e', table_name: 't3', column_count: 1, row_count: 3 },
      ]),
    );
    const pair = generateEd25519KeyPair();
    const env = buildAndSignVerificationReport({
      label: 'schema-count-test',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'a.sql',
        sizeBytes: 32,
        sha256: 'a'.repeat(64),
        detectedFormat: 'plain',
        formatUsed: 'plain',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 100,
        restoreDurationMs: 100,
        verificationDurationMs: 50,
        rtoMs: 250,
        rtoTargetSeconds: null,
      },
      restore: { success: true, exitCode: 0, errorSummary: null },
      tables: multiSchema,
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });
    expect(env.report.inventory.schemaCount).toBe(3);
    const serialized = JSON.stringify(env);
    expect(serialized).not.toContain('rawSchema');
    expect(serialized).not.toContain('rawTable');
    expect(serialized).not.toContain('\x1b');
    expect(serialized).not.toContain('\u202e');
    expect(verifySignedReport(env, pair.publicKeyPem).valid).toBe(true);
  });
});

describe('parseSqlAssertion & evaluateSqlStdout', () => {
  it('parses SQL assertions containing equals signs in WHERE clauses', () => {
    const parsed = parseSqlAssertion("active_admins=SELECT count(*) > 0 FROM users WHERE role = 'admin'");
    expect(parsed.name).toBe('active_admins');
    expect(parsed.sql).toBe("SELECT count(*) > 0 FROM users WHERE role = 'admin'");
  });

  it('rejects malformed SQL assertion specs and NUL bytes at preflight (P2)', () => {
    expect(() => parseSqlAssertion('no_equals_sign')).toThrow(AssertionValidationError);
    expect(() => parseSqlAssertion('bad name=SELECT 1')).toThrow(AssertionValidationError);
    expect(() => parseSqlAssertion('empty_sql=   ')).toThrow(AssertionValidationError);
    expect(() => parseSqlAssertion('nul_check=SELECT 1\0')).toThrow(AssertionValidationError);
    expect(() => parseSqlAssertion('nul\0name=SELECT 1')).toThrow(AssertionValidationError);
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

    // 5. P2: Pure ANSI/BiDi escape output and escape-wrapped falsy literals must evaluate as falsy
    const pureAnsi = evaluateSqlStdout(spec, '\x1b[31m\n');
    expect(pureAnsi.passed).toBe(false);
    expect(pureAnsi.actual).toBe('');
    const pureBidi = evaluateSqlStdout(spec, '\u202e\x1b[0m\n');
    expect(pureBidi.passed).toBe(false);
    expect(pureBidi.actual).toBe('');
    const ansiFalse = evaluateSqlStdout(spec, '\x1b[31mfalse\x1b[0m\n');
    expect(ansiFalse.passed).toBe(false);
    expect(ansiFalse.actual).toBe('false');
    const ansiZero = evaluateSqlStdout(spec, '\x1b[32m0.00\x1b[0m\n');
    expect(ansiZero.passed).toBe(false);
    expect(ansiZero.actual).toBe('0.00');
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

  it('guards totalRows against MAX_SAFE_INTEGER overflow and requires restore.exitCode === 0 for PASS in buildAndSignVerificationReport (P2 #1)', () => {
    const pair = generateEd25519KeyPair();
    const baseInput = {
      drillId: '33333333-3333-3333-3333-333333333333',
      timestampUtc: '2026-12-30T00:00:00.000Z',
      label: 'p2-guard',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'prod.dump',
        sizeBytes: 1024,
        sha256: 'e'.repeat(64),
        detectedFormat: 'custom' as const,
        formatUsed: 'custom' as const,
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 500,
        restoreDurationMs: 250,
        verificationDurationMs: 50,
        rtoMs: 800,
        rtoTargetSeconds: null,
      },
      restore: {
        success: true,
        exitCode: 0 as number | null,
        errorSummary: null,
      },
      tables: [{ schema: 'public', table: 'a', columnCount: 1, rowCount: 10 }],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided' as const,
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    };

    // Overflowing totalRows (> Number.MAX_SAFE_INTEGER) throws RangeError
    expect(() =>
      buildAndSignVerificationReport({
        ...baseInput,
        tables: [
          { schema: 'public', table: 'a', columnCount: 1, rowCount: Number.MAX_SAFE_INTEGER },
          { schema: 'public', table: 'b', columnCount: 1, rowCount: 1 },
        ],
      }),
    ).toThrow(RangeError);

    // restore.success === true with exitCode !== 0 (3 or null) must produce FAIL, never contradictory PASS
    for (const badExitCode of [3, null] as const) {
      const env = buildAndSignVerificationReport({
        ...baseInput,
        restore: { success: true, exitCode: badExitCode, errorSummary: null },
      });
      expect(env.report.status).toBe('FAIL');
      expect(verifySignedReport(env, pair.publicKeyPem).valid).toBe(true);
    }
  });
});

describe('validateReadOnlyAssertionSql (BC-30R2-04)', () => {
  it('accepts valid single-statement read-only queries including strings, dollar quotes, comments, and optional trailing semicolon', () => {
    const validQueries = [
      'SELECT 1',
      'SELECT count(*) > 0 FROM public.users;',
      'SELECT count(*) > 0 FROM public.users; -- trailing comment',
      'SELECT count(*) > 0 FROM public.users -- trailing cr comment\r',
      '/* leading /* nested */ comment */ SELECT 1 /* trailing */;',
      "WITH active AS (SELECT id FROM public.users WHERE role = 'admin') SELECT count(*) FROM active",
      'VALUES (1)',
      'TABLE public.users LIMIT 1',
      '(SELECT 1) UNION (SELECT 2)',
      '((SELECT count(*) FROM public.users))',
      "SELECT 'a; ROLLBACK; b' = 'a; ROLLBACK; b'",
      "SELECT E'it\\'s; still; one\\nstring'",
      "SELECT U&'semi\\003b; inside' = 'x'",
      'SELECT $$semi; ROLLBACK; \\! id$$',
      'SELECT $tag$semi; BEGIN TRANSACTION READ WRITE; $tag$',
      'SELECT "col;name" FROM public."my;table"',
      "SELECT 1.5e+2, 1.0, 0x1a, 0o17, 0b1010, B'101', X'ff'",
    ];

    for (const sql of validQueries) {
      expect(() => validateReadOnlyAssertionSql(sql), sql).not.toThrow();
    }
  });

  it('rejects multi-statement batches, transaction/GUC/DML/DDL starters, backslash meta-commands, escape-string tricks, and unterminated literals/comments', () => {
    const invalidQueries = [
      // PoC A / B / C multi-statement escapes
      'ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT pg_catalog.lo_create(0); COMMIT;',
      'ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT public.promote_admin(); COMMIT;',
      'ROLLBACK; SET statement_timeout = 0; SHOW statement_timeout;',
      'SELECT 1; ROLLBACK;',
      'SELECT 1; SET statement_timeout = 0',
      'SELECT 1;;',
      // CR-terminated single-line comments (matching PostgreSQL scan.l `--[^\r\n]*`)
      'SELECT 1 -- bypass\r; ROLLBACK; BEGIN TRANSACTION READ WRITE; SET statement_timeout = 0; SELECT 1',
      'SELECT 1 -- bypass\r\n; ROLLBACK;',
      '-- bypass\rROLLBACK',
      'SELECT 1 -- bypass\r\\! id',
      'SELECT 1 -- bypass\r\\i /etc/passwd',
      'SELECT 1\r\\! id',
      // Tricky escape string after numeric dot (`1.` + `e'\''` + `; ROLLBACK;`)
      "SELECT 1.e'\\''; ROLLBACK;",
      "SELECT 0x1e'\\''; ROLLBACK;",
      // Disallowed starters
      'ROLLBACK',
      'COMMIT',
      'END',
      'BEGIN',
      'START TRANSACTION READ WRITE',
      'SET statement_timeout = 0',
      'RESET ALL',
      'DO $$ BEGIN PERFORM 1; END $$',
      'CALL public.my_proc()',
      'PREPARE p AS SELECT 1',
      'EXECUTE p',
      'INSERT INTO public.users VALUES (1)',
      'UPDATE public.users SET role = \'admin\'',
      'DELETE FROM public.users',
      'CREATE TABLE evil(id int)',
      'ALTER TABLE public.users ADD COLUMN x int',
      'DROP TABLE public.users',
      'GRANT ALL ON public.users TO PUBLIC',
      'REVOKE ALL ON public.users FROM PUBLIC',
      "COPY (SELECT 1) TO PROGRAM 'id'",
      'LOCK TABLE public.users',
      'DISCARD ALL',
      'EXPLAIN SELECT 1',
      'SHOW statement_timeout',
      '(DELETE FROM public.users)',
      '(ROLLBACK)',
      // psql backslash meta-commands
      '\\! echo pwned',
      'SELECT 1\n\\! echo pwned',
      'SELECT 1 \\gexec',
      'SELECT 1 \\g /tmp/out',
      '\\copy public.users TO STDOUT',
      '\\i /etc/passwd',
      '\\connect postgres',
      // Unterminated literals / comments / unbalanced parens / empty / NUL
      "SELECT 'unterminated",
      "SELECT E'unterminated\\'",
      "SELECT E'trailing-backslash\\",
      "SELECT U&'unterminated",
      'SELECT "unterminated',
      'SELECT $$unterminated',
      'SELECT $abc$unterminated',
      'SELECT 1 /* unterminated',
      'SELECT 1 /* outer /* inner */ still open',
      'SELECT (1',
      'SELECT 1)',
      'SELECT (1; 2)',
      '',
      '   -- only comment',
      '/* only comment */',
      ';',
      'SELECT 1\0',
    ];

    for (const sql of invalidQueries) {
      expect(() => validateReadOnlyAssertionSql(sql), sql).toThrow(AssertionValidationError);
    }
  });

  it('tracks PostgreSQL <xe> quotecontinue across all 7 whitespace_with_newline variants, multi-segment chains, backtracking, and non-ASCII/$ identifier boundaries (BC-R12-01)', () => {
    const separators: Array<[string, string]> = [
      ['LF', '\n'],
      ['CR', '\r'],
      ['CRLF', '\r\n'],
      ['SPACE+LF+TAB', '  \n\t'],
      ['VTAB+LF+FF', '\x0b\n\x0c'],
      ['COMMENT+LF', ' -- comment\n'],
      ['COMMENT+CR', ' -- comment\r'],
    ];

    for (const [label, sep] of separators) {
      const breakoutSql = `SELECT E'a'${sep}'\\''; ROLLBACK; SET statement_timeout = 0; BEGIN TRANSACTION READ WRITE; SET ROLE pg_read_all_data; SELECT true; --'`;
      expect(() => validateReadOnlyAssertionSql(breakoutSql), `E' ${label}`).toThrow(
        AssertionValidationError,
      );

      const lowerBreakoutSql = `SELECT e'a'${sep}'\\''; ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT true; --'`;
      expect(() => validateReadOnlyAssertionSql(lowerBreakoutSql), `e' ${label}`).toThrow(
        AssertionValidationError,
      );
    }

    // Multi-segment chained continuations attempting multi-statement escape
    const chainedBreakouts = [
      "SELECT E'a'\n'b'\n'\\''; ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT true; --'",
      "SELECT E'a' -- c1\n -- c2\r\n'b'\r'\\''; ROLLBACK; --'",
      "SELECT E'a'\n''\n'\\''; ROLLBACK; --'",
      // quotecontinuefail backtracking: trailing -- comment followed by newline + semicolon must NOT swallow `; ROLLBACK`
      "SELECT E'a' -- comment\n; ROLLBACK;",
      "SELECT E'a' -- comment\r; ROLLBACK;",
      // Block comments are NOT part of PG whitespace_with_newline: `'\'` closes standard string, exposing `; ROLLBACK`
      "SELECT E'a' /*\n*/ '\\'; ROLLBACK; --'",
      // Unterminated continued <xe> segment
      "SELECT E'a'\n'unterminated",
      "SELECT E'a'\n'unterminated\\'",
      // Non-ASCII and `$` unquoted identifiers ending in `e`/`E` must NOT be mistaken for `<xe>`
      "SELECT äe'\\'; ROLLBACK; --'",
      "SELECT a$e'\\'; ROLLBACK; --'",
      "SELECT a$E'\\'; ROLLBACK; --'",
      "SELECT _E'\\'; ROLLBACK; --'",
      "SELECT a$$; ROLLBACK; --$$",
    ];

    for (const sql of chainedBreakouts) {
      expect(() => validateReadOnlyAssertionSql(sql), sql).toThrow(AssertionValidationError);
    }

    // Legitimate <xe> escape continuations and quotecontinuefail non-continuations MUST pass
    const validContinuations = [
      "SELECT E'hello\\n'\n'world\\''",
      "SELECT e'hello\\n'\r\n'world\\''",
      "SELECT E'part1' -- inline comment\n'part2\\''",
      "SELECT E'a'\n'b'\n'c\\''",
      "SELECT E'a'\n''",
      "SELECT E'a'\n''''",
      "SELECT E'a' -- trailing comment\nFROM public.users",
      "SELECT E'a' /*\n*/ 'standard'",
    ];

    for (const sql of validContinuations) {
      expect(() => validateReadOnlyAssertionSql(sql), sql).not.toThrow();
    }
  });
});
