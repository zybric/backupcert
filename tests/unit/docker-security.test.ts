import { describe, expect, it, vi } from 'vitest';
import { generateEd25519KeyPair } from '../../src/crypto.js';
import {
  buildReadOnlyPsqlArgs,
  quotePgIdentifier,
  remainingTimeoutMs,
  sanitizeStderr,
  TimeoutError,
} from '../../src/docker.js';
import { renderHtmlReport, renderMarkdownReport } from '../../src/renderers.js';
import { buildAndSignVerificationReport, withEphemeralContainer } from '../../src/verify.js';

describe('sanitizeStderr PII and row-data redaction', () => {
  it('redacts DETAIL tuples, COPY row contexts, LINE, STATEMENT, Command was, and secrets', () => {
    const rawStderr = [
      'psql:<stdin>:12: ERROR:  duplicate key value violates unique constraint "users_email_key"',
      'DETAIL:  Key (email)=(alice@example.com) already exists.',
      'DETAIL:  Failing row contains (42, alice@example.com, SSN-123-45-6789, foo (bar)).',
      'CONTEXT:  COPY public.users, line 4: "42\talice@example.com\tSSN-123-45-6789\tsupersecret"',
      'continued raw row line with bob@example.com',
      'psql:<stdin>:18: ERROR:  invalid input syntax for type integer: "carol@example.com"',
      'LINE 1: INSERT INTO public.users (id, email, secret) VALUES',
      "  (1, 'dave@example.com', 'top-secret-token');",
      '  ^',
      "STATEMENT:  INSERT INTO public.users VALUES (2, 'eve@example.com', 'pw-999');",
      'pg_restore: error: could not execute query: ERROR:  null value in column "email"',
      "Command was: INSERT INTO public.users (email) VALUES ('fiona@example.com');",
      'DETAIL:  Key (org_id, email)=(7, grace@example.com) is not present in table "orgs".',
      'CONTEXT:  COPY public.users, line 9, column email: "heidi@example.com"',
      'auth leak ephemeral_pw_xyz123',
    ].join('\n');

    const sanitized = sanitizeStderr(rawStderr, ['ephemeral_pw_xyz123']);

    // Zero PII or secret leakage
    for (const forbidden of [
      'alice@example.com',
      'bob@example.com',
      'carol@example.com',
      'dave@example.com',
      'eve@example.com',
      'fiona@example.com',
      'grace@example.com',
      'heidi@example.com',
      'SSN-123-45-6789',
      'supersecret',
      'top-secret-token',
      'pw-999',
      'ephemeral_pw_xyz123',
    ]) {
      expect(sanitized).not.toContain(forbidden);
    }

    // Retains structural diagnostic info for debugging
    expect(sanitized).toContain('duplicate key value violates unique constraint "users_email_key"');
    expect(sanitized).toContain('DETAIL:  Key (email)=([REDACTED]) already exists.');
    expect(sanitized).toContain('DETAIL:  Failing row contains ([REDACTED]).');
    expect(sanitized).toContain('CONTEXT:  COPY public.users, line 4: [REDACTED]');
    expect(sanitized).toContain('LINE 1: [REDACTED]');
    expect(sanitized).toContain('STATEMENT: [REDACTED]');
    expect(sanitized).toContain('Command was: [REDACTED]');
    expect(sanitized).toContain('DETAIL:  Key (org_id, email)=([REDACTED]) is not present in table "orgs".');
    expect(sanitized).toContain('CONTEXT:  COPY public.users, line 9, column email: [REDACTED]');

    // Also verify zero PII leaks into rendered JSON, Markdown, and HTML reports
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'pii-redaction-test',
      frameworks: ['SOC2-A1.2'],
      backup: {
        fileName: 'broken.sql',
        sizeBytes: 512,
        sha256: 'e'.repeat(64),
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
        bootDurationMs: 500,
        restoreDurationMs: 200,
        verificationDurationMs: 10,
        rtoMs: 710,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: sanitized,
      },
      tables: [],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });

    const jsonOut = JSON.stringify(envelope);
    const mdOut = renderMarkdownReport(envelope);
    const htmlOut = renderHtmlReport(envelope);

    for (const output of [jsonOut, mdOut, htmlOut]) {
      expect(output).not.toContain('alice@example.com');
      expect(output).not.toContain('SSN-123-45-6789');
      expect(output).not.toContain('dave@example.com');
      expect(output).toContain('[REDACTED]');
    }
  });

  it('redacts multiline DETAIL Failing row contains and DETAIL Key values without swallowing following diagnostics', () => {
    const rawStderr = [
      'psql:<stdin>:42: ERROR:  new row for relation "users" violates check constraint "users_bio_check"',
      'DETAIL:  Failing row contains (1, "line1',
      'SECRET_LINE_2_PII',
      'copy lowercase continuation SECRET_LOWER_COPY_PII',
      'line3").',
      'HINT:  Check your table constraints.',
      'psql:<stdin>:43: ERROR:  duplicate key value violates unique constraint "users_bio_key"',
      'DETAIL:  Key (bio)=(line1',
      'SECRET_BIO_PII) already exists.',
      'WARNING:  nonstandard use of escape in a string literal',
      'DETAIL:  Key (lower(email))=(SECRET_EXPR_EMAIL) already exists.',
      'DETAIL:  Key (period)=([SECRET_RANGE_A,SECRET_RANGE_B)) conflicts with existing key (period)=([SECRET_RANGE_C,SECRET_RANGE_D)).',
      'DETAIL:  Partition key of the failing row contains (region)=(SECRET_PARTITION_VAL).',
      'pg_restore: error: processing of archive failed',
      'NOTICE:  rollback complete',
    ].join('\n');

    const sanitized = sanitizeStderr(rawStderr, []);

    for (const forbidden of [
      'line1',
      'SECRET_LINE_2_PII',
      'SECRET_LOWER_COPY_PII',
      'line3',
      'SECRET_BIO_PII',
      'SECRET_EXPR_EMAIL',
      'SECRET_RANGE_A',
      'SECRET_RANGE_B',
      'SECRET_RANGE_C',
      'SECRET_RANGE_D',
      'SECRET_PARTITION_VAL',
    ]) {
      expect(sanitized).not.toContain(forbidden);
    }

    expect(sanitized).toContain('DETAIL:  Failing row contains ([REDACTED]).');
    expect(sanitized).toContain('HINT:  Check your table constraints.');
    expect(sanitized).toContain('DETAIL:  Key (bio)=([REDACTED])');
    expect(sanitized).toContain('WARNING:  nonstandard use of escape in a string literal');
    expect(sanitized).toContain('DETAIL:  Key (lower(email))=([REDACTED]) already exists.');
    expect(sanitized).toContain(
      'DETAIL:  Key (period)=([REDACTED]) conflicts with existing key ([REDACTED]).',
    );
    expect(sanitized).toContain(
      'DETAIL:  Partition key of the failing row contains ([REDACTED]).',
    );
    expect(sanitized).toContain('pg_restore: error: processing of archive failed');
    expect(sanitized).toContain('NOTICE:  rollback complete');
  });

  it('redacts PostgreSQL double-quoted error value literals across single-line and multiline errors', () => {
    const rawStderr = [
      'ERROR:  value "SECRET_INT_RANGE" is out of range for type integer',
      'ERROR:  invalid input value for enum user_role: "SECRET_ENUM_VAL"',
      'ERROR:  date/time field value out of range: "SECRET_DOB_1980"',
      'ERROR:  invalid input syntax for type uuid: "SECRET_UUID_VAL"',
      'ERROR:  invalid input syntax for type integer: "embedded"SECRET_EMBED_QUOTE"',
      'ERROR:  malformed array literal: "{SECRET_ARRAY_VAL}"',
      'ERROR:  malformed record literal: "(SECRET_RECORD_VAL)"',
      'ERROR:  malformed range literal: "[SECRET_RANGE_LIT)"',
      'ERROR:  value too long for type character varying(10): "SECRET_TOO_LONG"',
      'ERROR:  value too long for type character varying(10)',
      'ERROR:  invalid value "SECRET_FMT_VAL" for "YYYY"',
      'ERROR:  time zone "SECRET_TZ_VAL" not recognized',
      'ERROR:  syntax error in tsquery: "SECRET_TSQ_VAL"',
      'ERROR:  invalid cidr value: "SECRET_CIDR_VAL"',
      'ERROR:  syntax error at or near "SECRET_SYNTAX_TOK"',
      'DETAIL:  Token "SECRET_JSON_TOKEN" is invalid.',
      'DETAIL:  Expected string or "}", but found "SECRET_JSON_FOUND".',
      'DETAIL:  Expected "," or "}", but found "SECRET_JSON_PII".',
      'DETAIL:  Expected "," or "]", but found "SECRET_JSON_ARR_PII".',
      'DETAIL:  Expected ":", but found "SECRET_JSON_COLON_PII, but found "FAKE"".',
      'ERROR:  invalid input value for enum user_role: "SECRET_MULTI_ENUM_L1',
      'SECRET_MULTI_ENUM_L2"',
      'ERROR:  value "SECRET_MULTI_RANGE_L1',
      'SECRET_MULTI_RANGE_L2" is out of range for type bigint',
      'ERROR:  unterminated quoted string at or near "\'SECRET_UNTERM_L1',
      'SECRET_UNTERM_L2"',
      'ERROR:  null value in column "email" of relation "users" violates not-null constraint',
    ].join('\n');

    const sanitized = sanitizeStderr(rawStderr, []);

    for (const forbidden of [
      'SECRET_INT_RANGE',
      'SECRET_ENUM_VAL',
      'SECRET_DOB_1980',
      'SECRET_UUID_VAL',
      'SECRET_EMBED_QUOTE',
      'SECRET_ARRAY_VAL',
      'SECRET_RECORD_VAL',
      'SECRET_RANGE_LIT',
      'SECRET_TOO_LONG',
      'SECRET_FMT_VAL',
      'SECRET_TZ_VAL',
      'SECRET_TSQ_VAL',
      'SECRET_CIDR_VAL',
      'SECRET_SYNTAX_TOK',
      'SECRET_JSON_TOKEN',
      'SECRET_JSON_FOUND',
      'SECRET_JSON_PII',
      'SECRET_JSON_ARR_PII',
      'SECRET_JSON_COLON_PII',
      'SECRET_MULTI_ENUM_L1',
      'SECRET_MULTI_ENUM_L2',
      'SECRET_MULTI_RANGE_L1',
      'SECRET_MULTI_RANGE_L2',
      'SECRET_UNTERM_L1',
      'SECRET_UNTERM_L2',
    ]) {
      expect(sanitized).not.toContain(forbidden);
    }

    expect(sanitized).toContain('ERROR:  value "[REDACTED]" is out of range for type integer');
    expect(sanitized).toContain('ERROR:  invalid input value for enum user_role: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  date/time field value out of range: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid input syntax for type uuid: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid input syntax for type integer: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  malformed array literal: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  malformed record literal: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  malformed range literal: "[REDACTED]"');
    expect(sanitized).toContain(
      'ERROR:  value too long for type character varying(10): "[REDACTED]"',
    );
    expect(sanitized).toContain('ERROR:  value too long for type character varying(10)');
    expect(sanitized).toContain('ERROR:  invalid value "[REDACTED]" for "YYYY"');
    expect(sanitized).toContain('ERROR:  time zone "[REDACTED]" not recognized');
    expect(sanitized).toContain('ERROR:  syntax error in tsquery: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid cidr value: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  syntax error at or near "[REDACTED]"');
    expect(sanitized).toContain('DETAIL:  Token "[REDACTED]" is invalid.');
    expect(sanitized).toContain('DETAIL:  Expected string or "}", but found "[REDACTED]".');
    expect(sanitized).toContain('DETAIL:  Expected "," or "}", but found "[REDACTED]".');
    expect(sanitized).toContain('DETAIL:  Expected "," or "]", but found "[REDACTED]".');
    expect(sanitized).toContain('DETAIL:  Expected ":", but found "[REDACTED]".');
    expect(sanitized).toContain(
      'ERROR:  null value in column "email" of relation "users" violates not-null constraint',
    );

    // Ensure none of the adversarial secrets survive into issued JSON, Markdown, or HTML reports
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'quoted-literal-redaction-test',
      frameworks: ['SOC2-A1.2'],
      backup: {
        fileName: 'broken-literals.sql',
        sizeBytes: 256,
        sha256: 'f'.repeat(64),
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
        bootDurationMs: 400,
        restoreDurationMs: 150,
        verificationDurationMs: 10,
        rtoMs: 560,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: sanitized,
      },
      tables: [],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });

    for (const rendered of [
      JSON.stringify(envelope),
      renderMarkdownReport(envelope),
      renderHtmlReport(envelope),
    ]) {
      expect(rendered).not.toContain('SECRET_INT_RANGE');
      expect(rendered).not.toContain('SECRET_ENUM_VAL');
      expect(rendered).not.toContain('SECRET_DOB_1980');
      expect(rendered).not.toContain('SECRET_MULTI_ENUM_L2');
      expect(rendered).not.toContain('SECRET_MULTI_RANGE_L2');
    }
  });

  it('redacts multiline quoted error literals containing embedded double quotes and preserves following headers', () => {
    const rawStderr = [
      'DETAIL:  Token "{"email":"alice@corp.com"',
      '"ssn":"123-45-6789"}" is invalid.',
      'HINT:  Check JSON syntax.',
      'ERROR:  value "Bob "The Boss"',
      'SECRET_SSN_123" is out of range for type integer',
      'ERROR:  invalid input syntax for type integer: "{"name":"alice@corp.com"',
      '"ssn":"123-45-6789"}"',
      'CONTEXT:  COPY public.users, line 7: "raw_copy_secret"',
      'ERROR:  invalid input value for enum role: "He said "hi".',
      'SECRET_SSN_999"',
      'ERROR:  current transaction is aborted',
    ].join('\n');

    const sanitized = sanitizeStderr(rawStderr, []);

    for (const forbidden of [
      'alice@corp.com',
      '123-45-6789',
      'Bob',
      'The Boss',
      'SECRET_SSN_123',
      'He said',
      'SECRET_SSN_999',
      'raw_copy_secret',
    ]) {
      expect(sanitized).not.toContain(forbidden);
    }

    expect(sanitized).toContain('DETAIL:  Token "[REDACTED]"');
    expect(sanitized).toContain('HINT:  Check JSON syntax.');
    expect(sanitized).toContain('ERROR:  value "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid input syntax for type integer: "[REDACTED]"');
    expect(sanitized).toContain('CONTEXT:  COPY public.users, line 7: [REDACTED]');
    expect(sanitized).toContain('ERROR:  invalid input value for enum role: "[REDACTED]".');
    expect(sanitized).toContain('ERROR:  current transaction is aborted');
  });

  it('maintains linear O(N) performance on 100 KB adversarial non-matching ReDoS payloads', () => {
    const payloads = [
      `ERROR: ${'trailing junk after a at or near "'.repeat(3000)}X`,
      `ERROR: ${'trailing junk after '.repeat(5000)}X`,
      `ERROR: ${'value "'.repeat(15000)}X`,
      `ERROR: ${'time zone "'.repeat(10000)}X`,
      `ERROR: ${'invalid input syntax for a '.repeat(4000)}`,
      `ERROR: ${'invalid input value for enum e '.repeat(3500)}`,
      `ERROR: ${'invalid value "'.repeat(7000)}X`,
      `DETAIL: ${'Token "'.repeat(15000)}X`,
      `DETAIL: Expected ${', but found '.repeat(10000)}X`,
      `DETAIL: ${'Key ('.repeat(20000)}`,
      `psql:${':'.repeat(100000)}`,
    ];

    const startMs = performance.now();
    for (const payload of payloads) {
      sanitizeStderr(payload, []);
    }
    const elapsedMs = performance.now() - startMs;

    expect(elapsedMs).toBeLessThan(50);
  });
});

describe('hardened read-only psql execution args', () => {
  it('uses least-privilege role, -c (never stdin -i), PGOPTIONS, and preserves trailing -- comments', () => {
    const args = buildReadOnlyPsqlArgs({
      containerId: 'cid123',
      user: 'backupcert_ro_abcd1234',
      password: 'ro_secret_password',
      sql: 'SELECT count(*) > 0 FROM public.users -- sanity check',
      statementTimeoutMs: 15000,
    });

    // Must not pass -i (stdin) so psql cannot parse \! meta-commands from stdin
    expect(args).not.toContain('-i');
    expect(args).toContain('-U');
    expect(args[args.indexOf('-U') + 1]).toBe('backupcert_ro_abcd1234');
    expect(args).toContain('PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=15000');

    // First -c must start with BEGIN TRANSACTION READ ONLY; so even SQL starting with \!
    // is never interpreted by psql as a backslash meta-command
    const firstCIdx = args.indexOf('-c');
    expect(firstCIdx).toBeGreaterThan(-1);
    const firstQuery = args[firstCIdx + 1] ?? '';
    expect(firstQuery.startsWith('BEGIN TRANSACTION READ ONLY;\n')).toBe(true);
    expect(firstQuery.endsWith('-- sanity check')).toBe(true);

    // Second -c rolls back cleanly
    const secondCIdx = args.indexOf('-c', firstCIdx + 2);
    expect(args[secondCIdx + 1]).toBe('ROLLBACK');
  });

  it('safely quotes PostgreSQL identifiers and rejects NUL bytes', () => {
    expect(quotePgIdentifier('users')).toBe('"users"');
    expect(quotePgIdentifier('weird"name\n\\! id')).toBe('"weird""name\n\\! id"');
    expect(() => quotePgIdentifier('bad\0name')).toThrow();
  });
});

describe('strict timeout budget and pre-generated containerName cleanup', () => {
  it('remainingTimeoutMs throws TimeoutError immediately when deadline is reached or exceeded', () => {
    expect(remainingTimeoutMs(5000, 4200)).toBe(800);
    expect(() => remainingTimeoutMs(5000, 5000)).toThrow(TimeoutError);
    expect(() => remainingTimeoutMs(5000, 5500)).toThrow(TimeoutError);
  });

  it('attempts cleanup using pre-generated containerName when startContainer fails or times out', async () => {
    const destroyAsync = vi.fn().mockResolvedValue(true);
    const destroySync = vi.fn();

    await expect(
      withEphemeralContainer(
        false,
        {
          generateName: () => 'backupcert-pregen1234',
          startContainer: async (name) => {
            expect(name).toBe('backupcert-pregen1234');
            throw new TimeoutError('docker run timed out');
          },
          destroyAsync,
          destroySync,
        },
        async () => 'never-reached',
      ),
    ).rejects.toThrow(TimeoutError);

    expect(destroyAsync).toHaveBeenCalledTimes(1);
    expect(destroyAsync).toHaveBeenCalledWith('backupcert-pregen1234');
  });

  it('invokes destroySync with pre-generated containerName if SIGTERM arrives during startup', async () => {
    const destroyAsync = vi.fn().mockResolvedValue(true);
    const destroySync = vi.fn();
    const onSignalExit = vi.fn();

    let resolveStart!: () => void;
    const startGate = new Promise<void>((resolve) => {
      resolveStart = resolve;
    });

    const promise = withEphemeralContainer(
      false,
      {
        generateName: () => 'backupcert-sigterm99',
        startContainer: async (name) => {
          // Emit SIGTERM while docker run is still in flight
          process.emit('SIGTERM', 'SIGTERM');
          await startGate;
          return { containerId: 'cid-late', containerName: name, password: 'pw' };
        },
        destroyAsync,
        destroySync,
        onSignalExit,
      },
      async () => 'ok',
    );

    resolveStart();
    const out = await promise;

    expect(destroySync).toHaveBeenCalledWith('backupcert-sigterm99');
    expect(onSignalExit).toHaveBeenCalledWith(143);
    expect(destroyAsync).toHaveBeenCalledWith('cid-late');
    expect(out.containerDestroyed).toBe(true);
  });

  it('propagates containerDestroyed=false when destroyAsync fails to confirm removal', async () => {
    const destroyAsync = vi.fn().mockResolvedValue(false);
    const out = await withEphemeralContainer(
      false,
      {
        generateName: () => 'backupcert-sticky',
        startContainer: async (name) => ({
          containerId: 'cid-sticky',
          containerName: name,
          password: 'pw',
        }),
        destroyAsync,
        destroySync: vi.fn(),
      },
      async () => 'done',
    );

    expect(destroyAsync).toHaveBeenCalledWith('cid-sticky');
    expect(out.containerDestroyed).toBe(false);
  });
});
