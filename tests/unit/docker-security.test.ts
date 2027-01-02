import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import zlib from 'node:zlib';
import { describe, expect, it, vi } from 'vitest';
import { generateEd25519KeyPair, sha256File } from '../../src/crypto.js';
import {
  buildDockerRunArgs,
  buildPlainSqlEofTrailer,
  buildReadOnlyPsqlArgs,
  buildReadOnlyRoleSetupSql,
  buildRestoreInvocationSpec,
  buildSuperuserSetupPsqlArgs,
  buildSuperuserSetupPsqlStdin,
  classifyRestoreDiagnostics,
  CONTAINER_MEMORY_LIMIT,
  CONTAINER_MEMORY_SWAP_LIMIT,
  CONTAINER_PIDS_LIMIT,
  CONTAINER_REQUIRED_CAPS,
  createPlainSqlRestoreGuard,
  EXTENSIONS_INVENTORY_SQL,
  formatExpectedEofSentinelLine,
  hasTrailingEofSentinel,
  INVENTORY_METADATA_ONLY_SQL,
  INVENTORY_WITH_XPATH_SQL,
  isPsqlRawStderrErrorLine,
  MAX_EXTENSIONS_INVENTORY,
  parseRestoredExtensionsJson,
  parseRestoredInventoryJson,
  quotePgIdentifier,
  remainingTimeoutMs,
  sanitizeStderr,
  setupReadOnlyAssertionRole,
  streamHandleWithSha256,
  TimeoutError,
} from '../../src/docker.js';
import { renderHtmlReport, renderMarkdownReport } from '../../src/renderers.js';
import { buildAndSignVerificationReport, withEphemeralContainer } from '../../src/verify.js';

describe('sanitizeStderr PII and row-data redaction', () => {
  it('redacts DETAIL tuples, COPY row contexts, LINE, STATEMENT, Command was, and secrets', () => {
    const samples = [
      [
        'psql:<stdin>:12: ERROR:  duplicate key value violates unique constraint "users_email_key"',
        'DETAIL:  Key (email)=(alice@example.com) already exists.',
      ].join('\n'),
      'DETAIL:  Failing row contains (42, alice@example.com, SSN-123-45-6789, foo (bar)).',
      [
        'CONTEXT:  COPY public.users, line 4: "42\talice@example.com\tSSN-123-45-6789\tsupersecret"',
        'continued raw row line with bob@example.com',
      ].join('\n'),
      [
        'psql:<stdin>:18: ERROR:  invalid input syntax for type integer: "carol@example.com"',
        'LINE 1: INSERT INTO public.users (id, email, secret) VALUES',
        "  (1, 'dave@example.com', 'top-secret-token');",
        '  ^',
        "STATEMENT:  INSERT INTO public.users VALUES (2, 'eve@example.com', 'pw-999');",
      ].join('\n'),
      [
        'pg_restore: error: could not execute query: ERROR:  null value in column "email"',
        'DETAIL:  Key (org_id, email)=(7, grace@example.com) is not present in table "orgs".',
      ].join('\n'),
      [
        'CONTEXT:  COPY public.users, line 9, column email: "heidi@example.com"',
        "Command was: INSERT INTO public.users (email) VALUES ('fiona@example.com');",
        'pg_restore: warning: errors ignored on restore: 1',
      ].join('\n'),
      'auth leak ephemeral_pw_xyz123',
    ];

    const sanitized = samples.map((s) => sanitizeStderr(s, ['ephemeral_pw_xyz123'])).join('\n');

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
    const samples = [
      [
        'psql:<stdin>:42: ERROR:  new row for relation "users" violates check constraint "users_bio_check"',
        'DETAIL:  Failing row contains (1, "line1',
        'SECRET_LINE_2_PII',
        'copy lowercase continuation SECRET_LOWER_COPY_PII',
        'line3").',
        'HINT:  Check your table constraints.',
        'psql:<stdin>:43: ERROR:  duplicate key value violates unique constraint "users_bio_key"',
      ].join('\n'),
      [
        'DETAIL:  Key (bio)=(line1',
        'SECRET_BIO_PII) already exists.',
        'WARNING:  nonstandard use of escape in a string literal',
      ].join('\n'),
      'DETAIL:  Key (lower(email))=(SECRET_EXPR_EMAIL) already exists.',
      'DETAIL:  Key (period)=([SECRET_RANGE_A,SECRET_RANGE_B)) conflicts with existing key (period)=([SECRET_RANGE_C,SECRET_RANGE_D)).',
      [
        'DETAIL:  Partition key of the failing row contains (region)=(SECRET_PARTITION_VAL).',
        'pg_restore: error: processing of archive failed',
      ].join('\n'),
      'NOTICE:  rollback complete',
    ];

    const sanitized = samples.map((s) => sanitizeStderr(s, [])).join('\n');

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
    // BC-29R2-03: bare HINT:/WARNING: cannot exit DETAIL: Failing row / DETAIL: Key without a hard tool boundary
    expect(sanitized).not.toContain('HINT:  Check your table constraints.');
    expect(sanitized).toContain('DETAIL:  Key (bio)=([REDACTED])');
    expect(sanitized).not.toContain('WARNING:  nonstandard use of escape in a string literal');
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
    const singleLineVectors = [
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
      'ERROR:  null value in column "email" of relation "users" violates not-null constraint',
    ];

    const multilineVectors = [
      'ERROR:  invalid input value for enum user_role: "SECRET_MULTI_ENUM_L1\nSECRET_MULTI_ENUM_L2"',
      'ERROR:  value "SECRET_MULTI_RANGE_L1\nSECRET_MULTI_RANGE_L2" is out of range for type bigint',
      'ERROR:  unterminated quoted string at or near "\'SECRET_UNTERM_L1\nSECRET_UNTERM_L2"',
    ];

    const sanitized = [...singleLineVectors, ...multilineVectors]
      .map((v) => sanitizeStderr(v, []))
      .join('\n');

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
    const vectors = [
      [
        'DETAIL:  Token "{"email":"alice@corp.com"',
        '"ssn":"123-45-6789"}" is invalid.',
        'psql:<stdin>:10: ERROR:  current transaction is aborted',
      ].join('\n'),
      [
        'ERROR:  value "Bob "The Boss"',
        'SECRET_SSN_123" is out of range for type integer',
      ].join('\n'),
      [
        'ERROR:  invalid input syntax for type integer: "{"name":"alice@corp.com"',
        '"ssn":"123-45-6789"}"',
      ].join('\n'),
      'CONTEXT:  COPY public.users, line 7: "raw_copy_secret"',
      [
        'psql:<stdin>:14: ERROR:  invalid input value for enum role: "He said "hi".',
        'SECRET_SSN_999"',
        'psql:<stdin>:15: ERROR:  current transaction is aborted',
      ].join('\n'),
    ];

    const sanitized = vectors.map((v) => sanitizeStderr(v, [])).join('\n');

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
    expect(sanitized).toContain('psql:<stdin>:10: ERROR:  current transaction is aborted');
    expect(sanitized).toContain('ERROR:  value "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid input syntax for type integer: "[REDACTED]"');
    expect(sanitized).toContain('CONTEXT:  COPY public.users, line 7: [REDACTED]');
    expect(sanitized).toContain('ERROR:  invalid input value for enum role: "[REDACTED]".');
    expect(sanitized).toContain('psql:<stdin>:15: ERROR:  current transaction is aborted');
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

  it('blocks BC-CLI-03 bypasses: JSON context, XML DETAIL, bound parameters, quoted colon identifiers, timezone displacement, multiline for-suffix, and non-column-0/mixed-case/COPY block exits', () => {
    // Evaluate each independent diagnostic stream separately so fail-closed blocks remain
    // strictly fail-closed without downgrading back to normal mode.
    const vector1 = [
      'ERROR:  invalid input syntax for type json',
      'CONTEXT:  JSON data, line 1: {"email":"alice@example.com","ssn":"123-45-6789",bad}',
    ].join('\n');
    const vector2 = [
      'psql:<stdin>:20: ERROR:  new row for relation "users" violates check constraint',
      'DETAIL:  Failing row contains (1, "start',
      'Info: alice@example.com',
      'Warning: 123-45-6789',
      'Error: leak-after-error',
      'Detail: leak-after-detail',
      'Hint: leak-after-hint',
      'Notice: leak-after-notice',
      'Context: leak-after-context',
      'COPY users alice@example.com',
      'COPY 5 123-45-6789',
      '  ERROR: indented-alice@example.com',
      '  DETAIL: indented-123-45-6789',
      '  HINT: indented-secret',
      'trailing-row-secret-after-bypass-attempts").',
      'HINT:  Safe structural hint after redacted block.',
      'Command was: INSERT INTO public.users VALUES (1,',
      'Info: cmd-continuation-alice@example.com',
      'INFO: alice@example.com',
      'ERROR:  alice@example.com',
      'DETAIL:  Key (email)=(alice@example.com) already exists.',
      'HINT:  cmd-hint-123-45-6789',
      'COPY public.users cmd-continuation-123-45-6789);',
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const vector3 = [
      'ERROR:  invalid XML content',
      'DETAIL:  line 1: StartTag: invalid element name',
      '<user email="alice@example.com" ssn="123-45-6789">',
      '^',
      'DETAIL:  parameters: $1 = \'alice@example.com\', $2 = \'123-45-6789\'',
      'CONTEXT:  unnamed portal parameter $1 = \'alice@example.com\'',
      'CONTEXT:  SQL statement "INSERT INTO users VALUES (\'123-45-6789\')"',
    ].join('\n');
    const vector4a = [
      'CONTEXT:  COPY "ns:users", line 1: "alice@example.com\t123-45-6789"',
      'CONTEXT:  COPY "my:schema"."ns:users", line 2, column "user:email": "alice@example.com"',
      'CONTEXT:  COPY "ns:""q"":users", line 3: "123-45-6789"',
      'CONTEXT:  COPY unparseable weird alice@example.com',
    ];
    const vector4b = [
      'psql:<stdin>:50: ERROR:  time zone displacement out of range: "alice@example.com 123-45-6789"',
    ].join('\n');
    const vector4c = [
      [
        'psql:<stdin>:51: ERROR:  invalid value "foo" for bar alice@example.com',
        '123-45-6789" for "YYYY"',
      ].join('\n'),
      [
        'ERROR:  value "x" is out of range for type integer alice@example.com',
        '123-45-6789" is out of range for type integer',
      ].join('\n'),
      [
        'ERROR:  time zone "x" not recognized alice@example.com',
        '123-45-6789" not recognized',
      ].join('\n'),
      'LOG:  column-0 uppercase log exits cleanly',
      'DEBUG1:  column-0 uppercase debug1 exits cleanly',
    ];

    const sanitized = [vector1, vector2, vector3, ...vector4a, vector4b, ...vector4c]
      .map((v) => sanitizeStderr(v, []))
      .join('\n');

    for (const forbidden of [
      'alice@example.com',
      '123-45-6789',
      'leak-after-error',
      'leak-after-detail',
      'leak-after-hint',
      'leak-after-notice',
      'leak-after-context',
      'indented-secret',
      'trailing-row-secret-after-bypass-attempts',
      'cmd-continuation',
      'cmd-hint',
      '<user',
      'StartTag',
      'bar ',
      'INSERT INTO users',
    ]) {
      expect(sanitized).not.toContain(forbidden);
    }

    expect(sanitized).toContain('CONTEXT:  JSON data, line 1: [REDACTED]');
    expect(sanitized).not.toContain('HINT:  Safe structural hint after redacted block.');
    expect(sanitized).toContain('Command was: [REDACTED]');
    expect(sanitized).toContain('pg_restore: error: processing of archive failed');
    expect(sanitized).toContain('CONTEXT:  COPY "ns:users", line 1: [REDACTED]');
    expect(sanitized).toContain(
      'CONTEXT:  COPY "my:schema"."ns:users", line 2, column "user:email": [REDACTED]',
    );
    expect(sanitized).toContain('CONTEXT:  COPY "ns:""q"":users", line 3: [REDACTED]');
    expect(sanitized).toContain('ERROR:  time zone displacement out of range: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid value "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  value "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  time zone "[REDACTED]"');
    expect(sanitized).toContain('LOG:  column-0 uppercase log exits cleanly');
    expect(sanitized).toContain('DEBUG1:  column-0 uppercase debug1 exits cleanly');
  });

  it('prevents Command was: and DETAIL: multiline block escapes via single-space tags, bare tags, and fake tool prefixes', () => {
    const commandBlockStderr = [
      "Command was: INSERT INTO notes(body) VALUES ('line1",
      'INFO: alice@example.com',
      'ERROR:  alice@example.com',
      'WARNING:  123-45-6789',
      'psql:restore.sql:12: ERROR:  fake-inside-command-alice@example.com',
      "123-45-6789');",
      'pg_restore: error: could not execute query: ERROR:  permission denied',
    ].join('\n');

    const cleanedCmd = sanitizeStderr(commandBlockStderr, []);
    expect(cleanedCmd).not.toContain('alice@example.com');
    expect(cleanedCmd).not.toContain('123-45-6789');
    expect(cleanedCmd).not.toContain('fake-inside-command');
    expect(cleanedCmd).toContain('Command was: [REDACTED]');
    expect(cleanedCmd).toContain('pg_restore: error: could not execute query: ERROR:  permission denied');

    const detailBlockStderr = [
      'DETAIL:  Failing row contains (1, "line1',
      'INFO: alice@example.com',
      'ERROR: 123-45-6789',
      'psql: fake alice@example.com',
      'pg_restore: fake 123-45-6789',
      'tail-secret").',
      'psql:<stdin>:12: ERROR:  current transaction is aborted',
    ].join('\n');

    const cleanedDetail = sanitizeStderr(detailBlockStderr, []);
    expect(cleanedDetail).not.toContain('alice@example.com');
    expect(cleanedDetail).not.toContain('123-45-6789');
    expect(cleanedDetail).not.toContain('tail-secret');
    expect(cleanedDetail).toContain('DETAIL:  Failing row contains ([REDACTED]).');
    expect(cleanedDetail).toContain('psql:<stdin>:12: ERROR:  current transaction is aborted');
  });

  it('redacts PostgreSQL 16 interval field, unterminated literal/comment, and invalid Unicode escape ERROR lines', () => {
    const lines = [
      'ERROR:  interval field value out of range: "alice@example.com"',
      'ERROR:  unterminated dollar-quoted string at or near "$$alice@example.com"',
      'ERROR:  unterminated bit string literal at or near "b\'alice@example.com"',
      'ERROR:  unterminated /* comment at or near "/* alice@example.com"',
      'ERROR:  unterminated hexadecimal string literal at or near "0xalice@example.com"',
      'ERROR:  invalid Unicode escape at or near "\\u1234alice@example.com"',
      'ERROR:  invalid Unicode escape value at or near "\\u0000alice@example.com"',
    ];

    const sanitized = lines.map((line) => sanitizeStderr(line, [])).join('\n');
    expect(sanitized).not.toContain('alice@example.com');
    expect(sanitized).toContain('ERROR:  interval field value out of range: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  unterminated dollar-quoted string at or near "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  unterminated bit string literal at or near "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  unterminated /* comment at or near "[REDACTED]"');
    expect(sanitized).toContain(
      'ERROR:  unterminated hexadecimal string literal at or near "[REDACTED]"',
    );
    expect(sanitized).toContain('ERROR:  invalid Unicode escape at or near "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid Unicode escape value at or near "[REDACTED]"');
  });

  it('blocks BC-FZ-03 bypasses: multiline col-0 block breakout, PG 16/17 error literals, >8 header colons, and indented/ANSI-prefixed labels', () => {
    const vectors = [
      // 1. Multiline values containing col-0 headers inside Failing row / Key / COPY / Command was
      "DETAIL:  Failing row contains (1, 'line1\nWARNING:  SECRET_PII_L2\nSECRET_PII_L3').",
      "DETAIL:  Key (bio)=(line1\nWARNING:  SECRET_KEY_L2\nSECRET_KEY_L3) already exists.",
      'CONTEXT:  COPY public.users, line 4: "line1\nWARNING:  SECRET_COPY_L2\nSECRET_COPY_L3"',
      "Command was: INSERT INTO t VALUES ('a\npg_restore: warning: SECRET_CMD');",
      "Command was: INSERT INTO t VALUES ($$a\npg_restore: error: SECRET_DOLLAR_CMD$$);",
      // 2. PostgreSQL 16/17 error messages leaking raw literals
      'ERROR:  invalid hexadecimal integer at or near "0xSECRET_HEX"',
      'ERROR:  invalid octal integer at or near "0oSECRET_OCT"',
      'ERROR:  invalid binary integer at or near "0bSECRET_BIN"',
      'ERROR:  invalid Unicode surrogate pair at or near "SECRET_SURR"',
      'ERROR:  invalid unit: "SECRET_UNIT"',
      'ERROR:  invalid mask length: "SECRET_MASK"',
      'ERROR:  unrecognized time zone name: "SECRET_TZ_NAME"',
      'ERROR:  time zone abbreviation "SECRET_TZ_ABBR" is not used in time zone "UTC"',
      'ERROR:  date/time value "SECRET_DT_VAL" is no longer supported',
      'ERROR:  invalid symbol "SECRET_B64" found while decoding base64 sequence',
      'ERROR:  improper qualified name (too many dotted names): a.b.c.SECRET_QUAL',
      // 3. Table names containing >8 colons triggering MAX_HEADER_COLONS truncation
      'pg_restore: error: COPY failed for table "a:b:c:d:e:f:g:h": ERROR:  invalid input syntax for type integer: "SECRET_COLONS"',
      // 4. Indented or ANSI-escape-prefixed labels
      "  STATEMENT:  INSERT INTO users VALUES ('SECRET_INDENT_STMT');",
      "  LINE 1: INSERT INTO users VALUES ('SECRET_INDENT_LINE');",
      "  QUERY: SELECT 'SECRET_INDENT_QUERY';",
      "  Command was: INSERT INTO users VALUES ('SECRET_INDENT_CMD');",
      '\x1b[31mDETAIL:  Failing row contains (1, \'SECRET_ANSI_DETAIL\').',
      '\x1b[1;31mSTATEMENT:  SELECT \'SECRET_ANSI_STMT\';',
    ];

    for (const vector of vectors) {
      const sanitized = sanitizeStderr(vector, []);
      expect(sanitized).not.toMatch(/SECRET_/);
      expect(sanitized).toContain('[REDACTED]');
    }

    // Verify legitimate diagnostic headers following closed blocks (separated by hard tool boundary) are still preserved
    const combined = [
      "DETAIL:  Failing row contains (1, 'line1",
      'WARNING:  SECRET_PII_L2',
      "SECRET_PII_L3').",
      'HINT:  Dropped bare hint after failing row.',
      "Command was: INSERT INTO t VALUES ('a",
      "pg_restore: warning: SECRET_CMD');",
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const cleanedCombined = sanitizeStderr(combined, []);
    expect(cleanedCombined).not.toMatch(/SECRET_/);
    expect(cleanedCombined).not.toContain('Dropped bare hint after failing row.');
    expect(cleanedCombined).toContain('Command was: [REDACTED]');
    expect(cleanedCombined).toContain('pg_restore: error: processing of archive failed');
  });

  it('blocks Round 2 BC-FZ-03 vectors: multiline STATEMENT/LINE/QUERY/ERROR escapes, double-quoted identifiers and UTF-8 dollar tags, premature block closure, and OSC/C1 CSI/control escapes', () => {
    const vectors = [
      // Finding 1: multiline STATEMENT / LINE / QUERY and multiline quoted ERROR escapes
      "STATEMENT:  INSERT INTO t VALUES ('line1\nWARNING:  SECRET_STMT_WARN\n');",
      "LINE 1: INSERT INTO t VALUES ('line1\nWARNING:  SECRET_LINE_WARN\n');",
      "QUERY:  SELECT 'line1\nERROR:  SECRET_QUERY_ERR\n';",
      'ERROR:  invalid input syntax for type integer: "line1\nWARNING:  SECRET_ERR_WARN\n"',
      'ERROR:  value "line1\nINFO:  SECRET_VAL_INFO\n" is out of range for type integer',
      // Finding 2: double-quoted identifiers with apostrophe/double-dash and UTF-8/long dollar-quote tags
      'Command was: INSERT INTO "my\'table" VALUES (\'line1\npg_restore: warning: SECRET_CMD_DQUOTE\n\');',
      'Command was: SELECT "col--x", \'line1\npg_restore: warning: SECRET_CMD_DASH\n\';',
      'Command was: INSERT INTO t VALUES ($α$line1\npg_restore: warning: SECRET_CMD_UTF8_TAG\n$α$);',
      `Command was: INSERT INTO t VALUES ($${'tag'.repeat(30)}$line1\npg_restore: warning: SECRET_CMD_LONG_TAG\n$${'tag'.repeat(30)}$);`,
      // Finding 3: premature awaitingClose termination on Failing row / Key / COPY
      "DETAIL:  Failing row contains (1, 'See note (a).\nWARNING:  SECRET_PREMATURE_FR1\n').",
      'DETAIL:  Failing row contains (1, See note (a).\nWARNING:  SECRET_PREMATURE_FR2\n).',
      'DETAIL:  Key (bio)=(val)\nWARNING:  SECRET_PREMATURE_KEY1\n) already exists.',
      'CONTEXT:  COPY public.users, line 4: "He said "hi"\nWARNING:  SECRET_PREMATURE_COPY1\n"',
      // Finding 3: OSC, 8-bit C1 CSI, long CSI, and C0/C1 control sequences
      "\x1b]0;title\x07DETAIL:  Failing row contains (1, 'SECRET_OSC').",
      `\x1b]0;${'t'.repeat(5000)}\x07DETAIL:  Failing row contains (1, 'SECRET_LONG_OSC').`,
      "\x1b]0;title\x1b\\DETAIL:  Failing row contains (1, 'SECRET_OSC_ST').",
      "\x9b31mDETAIL:  Failing row contains (1, 'SECRET_C1_CSI').",
      `\x1b[${'0;'.repeat(100)}31mDETAIL:  Failing row contains (1, 'SECRET_LONG_CSI').`,
      "\x00\x07\x08DETAIL:  Failing row contains (1, 'SECRET_C0_CTRL').",
    ];

    for (const vector of vectors) {
      const sanitized = sanitizeStderr(vector, []);
      expect(sanitized).not.toMatch(/SECRET_/);
      expect(sanitized).toContain('[REDACTED]');
    }

    // Legitimate diagnostics following properly closed blocks must still be retained
    const followupVectors = [
      [
        "STATEMENT:  INSERT INTO t VALUES ('line1",
        'WARNING:  SECRET_STMT_WARN',
        "');",
        'HINT:  Legitimate hint after STATEMENT.',
      ].join('\n'),
      [
        'ERROR:  value "line1',
        'INFO:  SECRET_VAL_INFO',
        '" is out of range for type integer',
        'psql:<stdin>:55: ERROR:  current transaction is aborted',
      ].join('\n'),
      [
        "DETAIL:  Failing row contains (1, 'See note (a).",
        'WARNING:  SECRET_PREMATURE_FR1',
        "').",
        'psql:<stdin>:60: ERROR:  current transaction is aborted',
      ].join('\n'),
      [
        'DETAIL:  Key (bio)=(val)',
        'WARNING:  SECRET_PREMATURE_KEY1',
        ') already exists.',
        'pg_restore: error: could not execute query: ERROR:  current transaction is aborted',
      ].join('\n'),
      [
        'CONTEXT:  COPY public.users, line 4: "He said "hi"',
        'WARNING:  SECRET_PREMATURE_COPY1',
        '"',
        'pg_restore: error: processing of archive failed',
      ].join('\n'),
      [
        'Command was: INSERT INTO "my\'table" VALUES ($α$line1',
        'pg_restore: warning: SECRET_CMD_UTF8_TAG',
        '$α$);',
        'pg_restore: error: processing of archive failed',
      ].join('\n'),
    ];

    const cleanedFollowups = followupVectors.map((v) => sanitizeStderr(v, [])).join('\n');
    expect(cleanedFollowups).not.toMatch(/SECRET_/);
    expect(cleanedFollowups).toContain('HINT:  Legitimate hint after STATEMENT.');
    expect(cleanedFollowups).toContain('psql:<stdin>:55: ERROR:  current transaction is aborted');
    expect(cleanedFollowups).toContain('psql:<stdin>:60: ERROR:  current transaction is aborted');
    expect(cleanedFollowups).toContain(
      'pg_restore: error: could not execute query: ERROR:  current transaction is aborted',
    );
    expect(cleanedFollowups).toContain('pg_restore: error: processing of archive failed');

    // Linear performance check on long OSC (terminated & unterminated) / CSI / dollar-tag payloads
    const startMs = performance.now();
    sanitizeStderr(`\x1b]0;${'x'.repeat(20000)}\x07DETAIL:  Failing row contains (1).`, []);
    sanitizeStderr(`${'\x1b]'.repeat(10000)}${'\x9d'.repeat(10000)}`, []);
    sanitizeStderr(`\x1b[${'0;'.repeat(20000)}31mDETAIL:  Failing row contains (1).`, []);
    sanitizeStderr(`Command was: SELECT $${'a'.repeat(50000)}`, []);
    expect(performance.now() - startMs).toBeLessThan(50);
  });

  it('blocks Round 3 inline-pattern needle-spoof escapes and preserves diagnostics after unquoted apostrophes and odd-quote COPY rows without O(N^2) slowdown', () => {
    // Finding #1: inline-pattern spoofed suffix needles on line 1 must still lock awaitingClose
    const inlineSpoofVectors = [
      'ERROR:  invalid value "foo" for bar\nWARNING:  SECRET_INLINE_NEEDLE_L1\n" for "YYYY"',
      'ERROR:  invalid value "foo" for bar\nWARNING:  SECRET_INLINE_TRUNCATED',
      'ERROR:  invalid value "foo" for "YYYY" extra\nWARNING:  SECRET_INLINE_QUOTED_NEEDLE\n" for "YYYY"',
      'ERROR:  time zone "foo" not recognized extra\nWARNING:  SECRET_INLINE_TZ_NEEDLE\n" not recognized',
      // Crafted multiline COPY with ERROR: inside must also remain redacted
      'CONTEXT:  COPY public.users, line 4: "He said "hi"\nERROR:  SECRET_COPY_ERR_IN_MULTILINE\n"',
      // Embedded pg_restore:/psql: headers inside unclosed multiline blocks must never unlock awaitingClose
      "DETAIL:  Failing row contains (1, 'line1\npg_restore: warning: SECRET_UNLOCK_1\nSECRET_UNLOCK_1_L3').",
      "DETAIL:  Failing row contains (1, 'line1\npsql:a:1: WARNING:  SECRET_UNLOCK_2\nSECRET_UNLOCK_2_L3').",
      'DETAIL:  Key (bio)=(line1\npg_restore: warning: SECRET_UNLOCK_3\nSECRET_UNLOCK_3_L3) already exists.',
      'CONTEXT:  COPY public.users, line 4: "line1\npg_restore: warning: SECRET_UNLOCK_4\nSECRET_UNLOCK_4_L3"',
      'ERROR:  invalid input syntax for type integer: "line1\npg_restore: warning: SECRET_UNLOCK_5\nSECRET_UNLOCK_5_L3"',
      'ERROR:  invalid value "line1\npg_restore: warning: SECRET_UNLOCK_6\nSECRET_UNLOCK_6_L3" for "YYYY"',
    ];
    for (const vector of inlineSpoofVectors) {
      const sanitized = sanitizeStderr(vector, []);
      expect(sanitized).not.toMatch(/SECRET_/);
      expect(sanitized).toContain('[REDACTED]');
    }

    // Finding #2: genuine single-line Failing row with apostrophes and COPY with odd quotes must NOT swallow later safe hard tool diagnostics
    const aposInput =
      "DETAIL:  Failing row contains (1, rock 'n roll, alice@example.com).\npsql:<stdin>:1: ERROR:  current transaction is aborted\npg_restore: error: processing of archive failed";
    const aposClean = sanitizeStderr(aposInput, []);
    expect(aposClean).not.toContain('alice@example.com');
    expect(aposClean).not.toContain('rock');
    expect(aposClean).toContain('psql:<stdin>:1: ERROR:  current transaction is aborted');
    expect(aposClean).toContain('pg_restore: error: processing of archive failed');

    const ninetiesInput =
      "DETAIL:  Failing row contains (1, '90s music).\npsql:<stdin>:2: ERROR:  current transaction is aborted";
    const ninetiesClean = sanitizeStderr(ninetiesInput, []);
    expect(ninetiesClean).not.toContain('music');
    expect(ninetiesClean).toContain('psql:<stdin>:2: ERROR:  current transaction is aborted');

    const copyOddInput =
      'CONTEXT:  COPY public.products, line 4: "42\t12" monitor"\npsql:<stdin>:3: ERROR:  current transaction is aborted\npg_restore: error: processing of archive failed';
    const copyOddClean = sanitizeStderr(copyOddInput, []);
    expect(copyOddClean).not.toContain('monitor');
    expect(copyOddClean).toContain('psql:<stdin>:3: ERROR:  current transaction is aborted');
    expect(copyOddClean).toContain('pg_restore: error: processing of archive failed');

    // Also verify single-line odd-quote COPY followed by non-header continuation still drops raw data
    const copyOddCont =
      'CONTEXT:  COPY public.products, line 4: "42\t12" monitor"\ncontinued raw SECRET_COPY_CONT';
    expect(sanitizeStderr(copyOddCont, [])).not.toContain('SECRET_COPY_CONT');

    // Linear O(N) check on 50KB multi-line odd-quote COPY + inline-pattern stderr
    const manyOddCopyLines = [
      ...Array.from(
        { length: 1000 },
        (_, idx) =>
          `CONTEXT:  COPY public.products, line ${idx}: "42\t12" monitor"\nERROR:  row ${idx} failed`,
      ),
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    expect(manyOddCopyLines.length).toBeGreaterThan(50000);
    const startMs = performance.now();
    const out = sanitizeStderr(manyOddCopyLines, []);
    expect(performance.now() - startMs).toBeLessThan(50);
    expect(out).not.toContain('monitor');
    expect(out).toContain('pg_restore: error: processing of archive failed');
  });

  it('blocks BC-R3-01: premature multi-line block closure, severity-prefixed closing lines, and fail-closed DETAIL/CONTEXT escapes across JSON/Markdown/HTML reports', () => {
    const vectors: Array<{ name: string; input: string; mustContain: string[]; mustNotContain?: string[] }> = [
      {
        name: 'DETAIL Failing row unbalanced paren premature close + WARNING continuation',
        input: [
          'DETAIL:  Failing row contains (1, extra)).',
          'WARNING:  note, alice@corp.example, SSN-123-45-6789).',
          'psql:<stdin>:70: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'DETAIL:  Failing row contains ([REDACTED]).',
          'psql:<stdin>:70: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'DETAIL Failing row multiple premature closes before last closing line',
        input: [
          'DETAIL:  Failing row contains (1, a)).',
          'WARNING:  mid, alice@corp.example).',
          'WARNING:  tail, SSN-123-45-6789).',
          'psql:<stdin>:71: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'DETAIL:  Failing row contains ([REDACTED]).',
          'psql:<stdin>:71: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'DETAIL Key premature close + WARNING closing line',
        input: [
          'DETAIL:  Key (note, email)=(foo) already exists.',
          'WARNING:  alice@corp.example, SSN-123-45-6789) already exists.',
          'psql:<stdin>:72: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'DETAIL:  Key (note, email)=([REDACTED])',
          'psql:<stdin>:72: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'CONTEXT COPY even quotes on line 1 + WARNING closing line',
        input: [
          'CONTEXT:  COPY public.users, line 4: "a"b"c"',
          'WARNING:  alice@corp.example SSN-123-45-6789"',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'CONTEXT:  COPY public.users, line 4: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'CONTEXT COPY odd quotes on line 1 + WARNING closing line (reverse scan must not skip WARNING)',
        input: [
          'CONTEXT:  COPY public.users, line 4: "He said "hi"',
          'WARNING:  alice@corp.example SSN-123-45-6789"',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'CONTEXT:  COPY public.users, line 4: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'ERROR trailing-quote premature close + WARNING closing line',
        input: [
          'ERROR:  invalid input syntax for type integer: "foo"',
          'WARNING:  alice@corp.example SSN-123-45-6789"',
          'psql:<stdin>:73: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid input syntax for type integer: "[REDACTED]"',
          'psql:<stdin>:73: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'ERROR inline-pattern premature close + WARNING closing line',
        input: [
          'ERROR:  value "foo" is out of range for type integer',
          'WARNING:  alice@corp.example SSN-123-45-6789" is out of range for type integer',
          'psql:<stdin>:74: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  value "[REDACTED]"',
          'psql:<stdin>:74: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'ERROR inline-pattern malformed line 1 + WARNING closing line',
        input: [
          'ERROR:  invalid value "foo" for "YYYY" extra',
          'WARNING:  alice@corp.example SSN-123-45-6789" for "YYYY"',
          'psql:<stdin>:75: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid value "[REDACTED]"',
          'psql:<stdin>:75: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'Fail-closed DETAIL XML parse error blocks WARNING/NOTICE/INFO/LOG/DEBUG/ERROR and allows HINT/CONTEXT/psql',
        input: [
          'ERROR:  invalid XML content',
          'DETAIL:  line 1: StartTag: invalid element name',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'NOTICE:  alice@corp.example',
          'INFO:  SSN-123-45-6789',
          'LOG:  alice@corp.example',
          'DEBUG1:  SSN-123-45-6789',
          'ERROR:  alice@corp.example',
          '</broken>',
          'CONTEXT:  COPY public.docs, line 2: "alice@corp.example"',
          'psql:<stdin>:99: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid XML content',
          'DETAIL:  [REDACTED]',
          // BC-29R2-02: bare column-0 CONTEXT: inside fail-closed DETAIL: uniformly redacts to [REDACTED]
          'CONTEXT:  [REDACTED]',
          'psql:<stdin>:99: ERROR:  current transaction is aborted',
        ],
        mustNotContain: ['</broken>'],
      },
      {
        name: 'Fail-closed DETAIL bound parameters blocks WARNING and HINT escape until hard tool boundary',
        input: [
          'ERROR:  bind failure',
          "DETAIL:  parameters: $1 = 'alice@corp.example'",
          'WARNING:  SSN-123-45-6789',
          'HINT:  alice@corp.example',
          'psql:<stdin>:100: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  bind failure',
          'DETAIL:  [REDACTED]',
          'psql:<stdin>:100: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'Fail-closed CONTEXT JSON data blocks WARNING/ERROR/HINT escape until hard tool boundary',
        input: [
          'ERROR:  invalid input syntax for type json',
          'CONTEXT:  JSON data, line 1: {"note": "line1',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'ERROR:  alice@corp.example',
          'HINT:  SSN-123-45-6789',
          '"}',
          'psql:<stdin>:101: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid input syntax for type json',
          'CONTEXT:  JSON data, line 1: [REDACTED]',
          'psql:<stdin>:101: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'Fail-closed CONTEXT unquoted COPY blocks WARNING escape until hard tool boundary',
        input: [
          'CONTEXT:  COPY public.users, line 4: raw_unquoted_value',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'CONTEXT:  COPY public.users, line 4: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
      },
    ];

    const combinedSanitized: string[] = [];
    for (const vec of vectors) {
      const sanitized = sanitizeStderr(vec.input, []);
      combinedSanitized.push(sanitized);
      expect(sanitized, vec.name).not.toContain('alice@corp.example');
      expect(sanitized, vec.name).not.toContain('SSN-123-45-6789');
      for (const forbidden of vec.mustNotContain ?? []) {
        expect(sanitized, vec.name).not.toContain(forbidden);
      }
      for (const expected of vec.mustContain) {
        expect(sanitized, vec.name).toContain(expected);
      }
    }

    // End-to-end report generation check (JSON, Markdown, HTML): zero PII leakage
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'bc-r3-01-report-check',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'r3-p1.sql',
        sizeBytes: 512,
        sha256: '1'.repeat(64),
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
        bootDurationMs: 300,
        restoreDurationMs: 120,
        verificationDurationMs: 10,
        rtoMs: 430,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: combinedSanitized.join('\n'),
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
      expect(rendered).not.toContain('alice@corp.example');
      expect(rendered).not.toContain('SSN-123-45-6789');
      expect(rendered).not.toContain('</broken>');
      expect(rendered).toContain('[REDACTED]');
    }
  });

  it('blocks BC-R3-02: bare date out of range, colon-containing quoted type/enum identifiers, invalid type/encoding names, and hstore single-quoted syntax errors', () => {
    const lines = [
      'ERROR:  date out of range: "9999999-01-01 alice@corp.example"',
      'ERROR:  invalid input syntax for type "ns:mytype": "alice@corp.example"',
      'ERROR:  invalid input syntax for type "my:schema"."ns:mytype": "SSN-123-45-6789"',
      'ERROR:  invalid input syntax for type "my:schema"."ns:""q"":mytype"[]: "alice@corp.example"',
      'ERROR:  invalid input syntax for type public."ns:mytype"(10): "SSN-123-45-6789"',
      'ERROR:  invalid input value for enum "ns:role": "SSN-123-45-6789"',
      'ERROR:  invalid input value for enum "my:schema"."ns:role": "alice@corp.example"',
      'ERROR:  value too long for type "ns:short_text"(8): "alice@corp.example"',
      'ERROR:  invalid type name "alice@corp.example"',
      'ERROR:  invalid encoding name: "SSN-123-45-6789"',
      "ERROR:  Syntax error near 'alice@corp.example' at position 4",
      'pg_restore: error: could not execute query: ERROR:  invalid input syntax for type "a:b:c:d": "alice@corp.example"',
      'ERROR:  value too long for type character varying(10)',
      'ERROR:  null value in column "email" of relation "users" violates not-null constraint',
    ];

    const sanitized = lines.map((line) => sanitizeStderr(line, [])).join('\n');
    const multilineHstore = sanitizeStderr(
      [
        "ERROR:  Syntax error near 'prefix' at position 1",
        "WARNING:  SSN-123-45-6789' at position 42",
      ].join('\n'),
      [],
    );
    expect(multilineHstore).not.toContain('SSN-123-45-6789');
    expect(multilineHstore).toContain("ERROR:  Syntax error near '[REDACTED]'");

    expect(sanitized).not.toContain('alice@corp.example');
    expect(sanitized).not.toContain('SSN-123-45-6789');
    expect(sanitized).not.toContain('9999999-01-01');

    expect(sanitized).toContain('ERROR:  date out of range: "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid input syntax for type "ns:mytype": "[REDACTED]"');
    expect(sanitized).toContain(
      'ERROR:  invalid input syntax for type "my:schema"."ns:mytype": "[REDACTED]"',
    );
    expect(sanitized).toContain(
      'ERROR:  invalid input syntax for type "my:schema"."ns:""q"":mytype"[]: "[REDACTED]"',
    );
    expect(sanitized).toContain(
      'ERROR:  invalid input syntax for type public."ns:mytype"(10): "[REDACTED]"',
    );
    expect(sanitized).toContain('ERROR:  invalid input value for enum "ns:role": "[REDACTED]"');
    expect(sanitized).toContain(
      'ERROR:  invalid input value for enum "my:schema"."ns:role": "[REDACTED]"',
    );
    expect(sanitized).toContain('ERROR:  value too long for type "ns:short_text"(8): "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid type name "[REDACTED]"');
    expect(sanitized).toContain('ERROR:  invalid encoding name: "[REDACTED]"');
    expect(sanitized).toContain("ERROR:  Syntax error near '[REDACTED]' at position 4");
    expect(sanitized).toContain(
      'pg_restore: error: could not execute query: ERROR:  invalid input syntax for type "a:b:c:d": "[REDACTED]"',
    );
    // Preserves non-PII structural diagnostics
    expect(sanitized).toContain('ERROR:  value too long for type character varying(10)');
    expect(sanitized).toContain(
      'ERROR:  null value in column "email" of relation "users" violates not-null constraint',
    );
  });

  it('blocks BC-R3-03: legacy standard_conforming_strings=off backslash-quote escapes without regressing standard trailing-backslash strings', () => {
    // 1. Legacy Command was: with \' escape followed by pg_restore: warning: PII continuation
    const legacyCommand = [
      "Command was: INSERT INTO public.notes VALUES ('prefix \\'",
      'pg_restore: warning: alice@corp.example SSN-123-45-6789',
      "');",
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const cleanLegacyCmd = sanitizeStderr(legacyCommand, []);
    expect(cleanLegacyCmd).not.toContain('alice@corp.example');
    expect(cleanLegacyCmd).not.toContain('SSN-123-45-6789');
    expect(cleanLegacyCmd).toContain('Command was: [REDACTED]');
    expect(cleanLegacyCmd).toContain('pg_restore: error: processing of archive failed');

    // 2. Legacy Command was: where closing quote appears on the spoofed pg_restore: line itself
    const legacyCommandSameLineClose = [
      "Command was: INSERT INTO public.notes VALUES ('prefix \\'",
      "pg_restore: warning: alice@corp.example SSN-123-45-6789');",
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const cleanSameLine = sanitizeStderr(legacyCommandSameLineClose, []);
    expect(cleanSameLine).not.toContain('alice@corp.example');
    expect(cleanSameLine).not.toContain('SSN-123-45-6789');
    expect(cleanSameLine).toContain('pg_restore: error: processing of archive failed');

    // 3. Legacy Command was: truncated (no closing quote at all)
    const legacyCommandTruncated = [
      "Command was: INSERT INTO public.notes VALUES ('prefix \\'",
      'pg_restore: warning: alice@corp.example SSN-123-45-6789',
    ].join('\n');
    const cleanTruncated = sanitizeStderr(legacyCommandTruncated, []);
    expect(cleanTruncated).not.toContain('alice@corp.example');
    expect(cleanTruncated).not.toContain('SSN-123-45-6789');

    // 4. Legacy STATEMENT: with \' escape followed by WARNING: PII continuation
    const legacyStmt = [
      "STATEMENT:  INSERT INTO public.notes VALUES ('prefix \\'",
      'WARNING:  alice@corp.example SSN-123-45-6789',
      "');",
      'HINT:  Check legacy string escaping.',
      'psql:<stdin>:12: ERROR:  current transaction is aborted',
    ].join('\n');
    const cleanLegacyStmt = sanitizeStderr(legacyStmt, []);
    expect(cleanLegacyStmt).not.toContain('alice@corp.example');
    expect(cleanLegacyStmt).not.toContain('SSN-123-45-6789');
    expect(cleanLegacyStmt).toContain('STATEMENT: [REDACTED]');
    // BC-R12-02: bare HINT: cannot exit single-sided ambiguous backslash-quote SQL blocks
    // without a strong trusted tool boundary (matching BC-29R2-03 fail-closed policy)
    expect(cleanLegacyStmt).not.toContain('HINT:  Check legacy string escaping.');
    expect(cleanLegacyStmt).toContain('psql:<stdin>:12: ERROR:  current transaction is aborted');

    // 5. Non-regression: standard_conforming_strings=on literal ending in backslash ('C:\Users\alice\')
    // followed by genuine separate pg_restore diagnostics and a later Command was:
    const standardBackslash = [
      "Command was: INSERT INTO public.paths VALUES ('C:\\Users\\alice\\');",
      'pg_restore: error: could not execute query: ERROR:  permission denied',
      "Command was: INSERT INTO public.other VALUES ('bob@corp.example');",
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const cleanStandard = sanitizeStderr(standardBackslash, []);
    expect(cleanStandard).not.toContain('alice');
    expect(cleanStandard).not.toContain('bob@corp.example');
    expect(cleanStandard).toContain(
      'pg_restore: error: could not execute query: ERROR:  permission denied',
    );
    expect(cleanStandard).toContain('pg_restore: error: processing of archive failed');
  });

  it('strips DCS/SOS/PM/APC and unterminated OSC control sequences before diagnostic parsing without ReDoS', () => {
    const vectors = [
      "\x1bP1$r\x1b\\DETAIL:  Failing row contains (1, 'SECRET_DCS_7BIT').",
      "\x901$r\x9cDETAIL:  Failing row contains (1, 'SECRET_DCS_8BIT').",
      "\x1bXignored\x1b\\DETAIL:  Failing row contains (1, 'SECRET_SOS').",
      "\x1b^ignored\x1b\\DETAIL:  Failing row contains (1, 'SECRET_PM').",
      "\x1b_ignored\x1b\\DETAIL:  Failing row contains (1, 'SECRET_APC').",
      "\x1b]0;unterminated-osc-title\nDETAIL:  Failing row contains (1, 'SECRET_UNTERM_OSC').",
    ];
    for (const vec of vectors) {
      const sanitized = sanitizeStderr(vec, []);
      expect(sanitized).not.toMatch(/SECRET_/);
      expect(sanitized).toContain('DETAIL:  Failing row contains ([REDACTED]).');
    }

    const startMs = performance.now();
    sanitizeStderr(`${'\x1bP'.repeat(10000)}${'\x1b_'.repeat(10000)}${'\x1b]'.repeat(10000)}`, []);
    expect(performance.now() - startMs).toBeLessThan(50);
  });

  it('blocks Round 2 PR #6 P1s (1A/1A-hstore/1B/1C/2A/2B/3A/3B) across JSON/Markdown/HTML reports and preserves legitimate subsequent diagnostics', () => {
    const vectors: Array<{
      name: string;
      input: string;
      mustContain: string[];
      mustNotContain?: string[];
    }> = [
      {
        name: 'PoC 1A: failing-row + embedded LINE 1: does not clear outer close index',
        input: [
          'DETAIL:  Failing row contains (1, extra)).',
          'LINE 1: x',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'real_tail).',
          'psql:<stdin>:80: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'DETAIL:  Failing row contains ([REDACTED]).',
          'psql:<stdin>:80: ERROR:  current transaction is aborted',
        ],
        mustNotContain: ['real_tail', 'LINE 1:'],
      },
      {
        name: 'PoC 1A-hstore: multiline hstore syntax error + embedded LINE 1:',
        input: [
          "ERROR:  Syntax error near 'a' at position 1",
          'LINE 1: x',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          "' at position 99",
          'psql:<stdin>:82: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          "ERROR:  Syntax error near '[REDACTED]'",
          'psql:<stdin>:82: ERROR:  current transaction is aborted',
        ],
        mustNotContain: ['LINE 1:'],
      },
      {
        name: 'PoC 1A-stmt-close: failing-row closing delimiter on embedded LINE 1: line',
        input: [
          'DETAIL:  Failing row contains (1, extra)).',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'LINE 1: real_tail).',
          'psql:<stdin>:81: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'DETAIL:  Failing row contains ([REDACTED]).',
          'psql:<stdin>:81: ERROR:  current transaction is aborted',
        ],
        mustNotContain: ['real_tail'],
      },
      {
        name: 'PoC 1B: cross-kind DETAIL Key inside trailing-quote does not clear outer close index',
        input: [
          'ERROR:  invalid input syntax for type integer: "foo"',
          'DETAIL:  Key (a)=(b) already exists.',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'real_tail"',
          'psql:<stdin>:83: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid input syntax for type integer: "[REDACTED]"',
          'psql:<stdin>:83: ERROR:  current transaction is aborted',
        ],
        mustNotContain: ['real_tail'],
      },
      {
        name: 'PoC 1B-copy: cross-kind DETAIL Key inside copy-quote does not clear outer close index',
        input: [
          'CONTEXT:  COPY public.users, line 4: "a"b"',
          'DETAIL:  Key (a)=(b) already exists.',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'real_tail"',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'CONTEXT:  COPY public.users, line 4: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
        mustNotContain: ['real_tail'],
      },
      {
        name: 'PoC 1C: failing-row closing delimiter carried on embedded pg_restore: line',
        input: [
          'DETAIL:  Failing row contains (1, extra)).',
          'pg_restore: warning: alice@corp.example SSN-123-45-6789).',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'DETAIL:  Failing row contains ([REDACTED]).',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'PoC 1C-quote: trailing-quote closing delimiter carried on embedded pg_restore: warning line',
        input: [
          'ERROR:  invalid input syntax for type integer: "foo"',
          'pg_restore: warning: alice@corp.example SSN-123-45-6789"',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid input syntax for type integer: "[REDACTED]"',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'PoC 2A: fail-closed XML DETAIL blocks HINT and 2-line trampolines until hard tool boundary',
        input: [
          'ERROR:  invalid XML content',
          'DETAIL:  line 1: StartTag: invalid element name',
          '<user>',
          'HINT:  alice@corp.example',
          '<ssn>SSN-123-45-6789</ssn>',
          '</user>',
          'DETAIL:  Failing row contains (1, x).',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'STATEMENT:  SELECT 1;',
          'WARNING:  alice@corp.example',
          'psql:<stdin>:200: ERROR:  current transaction is aborted',
        ].join('\n'),
        mustContain: [
          'ERROR:  invalid XML content',
          'DETAIL:  [REDACTED]',
          'psql:<stdin>:200: ERROR:  current transaction is aborted',
        ],
        mustNotContain: ['<user>', '<ssn>', '</user>'],
      },
      {
        name: 'PoC 2B: fail-closed bound parameters DETAIL blocks HINT escape',
        input: [
          "DETAIL:  parameters: $1 = 'line1",
          'HINT:  alice@corp.example',
          "SSN-123-45-6789'",
          'psql:<stdin>:201: ERROR:  statement failed',
        ].join('\n'),
        mustContain: ['DETAIL:  [REDACTED]', 'psql:<stdin>:201: ERROR:  statement failed'],
      },
      {
        name: 'PoC 3A: legacy UPDATE with non-EOL backslash-quote and embedded STATEMENT: before closing quote',
        input: [
          "Command was: UPDATE public.notes SET body = 'prefix \\' foo",
          'pg_restore: warning: alice@corp.example SSN-123-45-6789',
          'STATEMENT: x',
          "';",
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'Command was: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'PoC 3A-semi: legacy UPDATE with backslash-quote-semicolon and embedded STATEMENT:/Command was:',
        input: [
          "Command was: UPDATE public.notes SET body = 'prefix \\';",
          'pg_restore: warning: alice@corp.example SSN-123-45-6789',
          'STATEMENT: x',
          'Command was: y',
          "';",
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        mustContain: [
          'Command was: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'PoC 3B: truncated legacy INSERT with backslash-quote-paren (parenDepth=0, no semicolon)',
        input: [
          "Command was: INSERT INTO public.notes VALUES ('prefix \\')",
          'pg_restore: warning: alice@corp.example SSN-123-45-6789',
        ].join('\n'),
        mustContain: ['Command was: [REDACTED]'],
      },
    ];

    const sanitizedParts: string[] = [];
    for (const vec of vectors) {
      const sanitized = sanitizeStderr(vec.input, []);
      sanitizedParts.push(sanitized);
      expect(sanitized, vec.name).not.toContain('alice@corp.example');
      expect(sanitized, vec.name).not.toContain('SSN-123-45-6789');
      for (const forbidden of vec.mustNotContain ?? []) {
        expect(sanitized, vec.name).not.toContain(forbidden);
      }
      for (const expected of vec.mustContain) {
        expect(sanitized, vec.name).toContain(expected);
      }
    }

    // Non-PII preservation checks: standalone psql/pg_restore errors ending in quoted identifiers
    // and standard_conforming_strings=on trailing-backslash statements must not swallow subsequent diagnostics
    const nonPiiPreservation = [
      'psql:<stdin>:10: ERROR:  invalid input syntax for type integer: "bad_val"',
      'LINE 1: INSERT INTO public.t VALUES (1);',
      'psql:<stdin>:12: ERROR:  duplicate key value violates unique constraint "users_email_key"',
      'DETAIL:  Key (email)=(alice@corp.example) already exists.',
      'HINT:  Use ON CONFLICT DO NOTHING.',
      'pg_restore: error: could not execute query: ERROR:  null value in column "email" violates not-null constraint',
      "Command was: INSERT INTO public.paths VALUES ('C:\\Users\\alice\\');",
      'pg_restore: error: could not execute query: ERROR:  permission denied for table "audit_log"',
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const preserved = sanitizeStderr(nonPiiPreservation, []);
    expect(preserved).not.toContain('alice@corp.example');
    expect(preserved).not.toContain('bad_val');
    expect(preserved).toContain(
      'psql:<stdin>:12: ERROR:  duplicate key value violates unique constraint [REDACTED]',
    );
    expect(preserved).not.toContain('HINT:  Use ON CONFLICT DO NOTHING.');
    expect(preserved).toContain(
      'pg_restore: error: could not execute query: ERROR:  null value in column [REDACTED] violates not-null constraint',
    );
    expect(preserved).toContain(
      'pg_restore: error: could not execute query: ERROR:  permission denied for table [REDACTED]',
    );
    expect(preserved).toContain('pg_restore: error: processing of archive failed');

    // End-to-end JSON, Markdown, and HTML report assertions proving zero PII leakage
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'pr6-round2-p1-check',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'r3-round2.sql',
        sizeBytes: 512,
        sha256: '2'.repeat(64),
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
        bootDurationMs: 250,
        restoreDurationMs: 100,
        verificationDurationMs: 10,
        rtoMs: 360,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: sanitizedParts.join('\n'),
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
      expect(rendered).not.toContain('alice@corp.example');
      expect(rendered).not.toContain('SSN-123-45-6789');
      expect(rendered).not.toContain('real_tail');
      expect(rendered).not.toContain('<user>');
      expect(rendered).not.toContain('<ssn>');
      expect(rendered).toContain('[REDACTED]');
    }

    // Linear O(N) performance check with many embedded STATEMENT:/pg_restore:/DETAIL: lines
    const largeStress = [
      ...Array.from(
        { length: 1000 },
        (_, idx) =>
          `psql:<stdin>:${idx}: ERROR:  invalid input syntax for type integer: "val_${idx}"\nLINE 1: SELECT ${idx};\npg_restore: error: row ${idx} failed`,
      ),
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const perfStart = performance.now();
    const perfOut = sanitizeStderr(largeStress, []);
    expect(performance.now() - perfStart).toBeLessThan(80);
    expect(perfOut).not.toContain('val_999');
    expect(perfOut).toContain('psql:<stdin>:999: ERROR:  invalid input syntax for type [REDACTED]: "[REDACTED]"');
    expect(perfOut).toContain('pg_restore: error: processing of archive failed');
  });

  it('blocks BC-R4-01: embedded spoofed psql:/pg_restore: lines across all 5 closing-block categories and fail-closed DETAIL/CONTEXT while preserving genuine secondary diagnostics', () => {
    const piiL1 = 'PII_SSN_999_88_7777_L1';
    const piiL2 = 'MORE_PII_SSN_999_88_7777_L2';

    const closingBlockVectors: Array<{ name: string; input: string; expected: string[] }> = [
      {
        name: 'failing-row with spoofed psql:',
        input: [
          'DETAIL:  Failing row contains (1, ok)).',
          `psql:stdin:1: NOTICE: ${piiL1}`,
          piiL2,
          ').',
          'psql:<stdin>:90: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'DETAIL:  Failing row contains ([REDACTED]).',
          'psql:<stdin>:90: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'failing-row with spoofed pg_restore: warning:',
        input: [
          'DETAIL:  Failing row contains (1, ok)).',
          `pg_restore: warning: ${piiL1}`,
          piiL2,
          ').',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        expected: ['DETAIL:  Failing row contains ([REDACTED]).', 'pg_restore: error: processing of archive failed'],
      },
      {
        name: 'detail-key with spoofed psql: and pg_restore:',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          `psql:stdin:1: NOTICE: ${piiL1}`,
          `pg_restore: warning: ${piiL2}`,
          ') already exists.',
          'psql:<stdin>:91: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'DETAIL:  Key (bio)=([REDACTED])',
          'psql:<stdin>:91: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'copy-quote with spoofed psql: and pg_restore:',
        input: [
          'CONTEXT:  COPY public.users, line 4: "ok"',
          `pg_restore: warning: ${piiL1}`,
          `psql:stdin:1: NOTICE: ${piiL2}`,
          '"',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        expected: [
          'CONTEXT:  COPY public.users, line 4: [REDACTED]',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'trailing-quote ERROR with spoofed psql: and pg_restore:',
        input: [
          'ERROR:  invalid input syntax for type integer: "ok"',
          `psql:stdin:1: NOTICE: ${piiL1}`,
          piiL2,
          '"',
          'psql:<stdin>:92: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'ERROR:  invalid input syntax for type integer: "[REDACTED]"',
          'psql:<stdin>:92: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'inline-pattern ERROR with spoofed pg_restore: warning:',
        input: [
          'ERROR:  value "123" is out of range for type integer',
          `pg_restore: warning: ${piiL1}`,
          piiL2,
          '" is out of range for type integer',
          'psql:<stdin>:93: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'ERROR:  value "[REDACTED]"',
          'psql:<stdin>:93: ERROR:  current transaction is aborted',
        ],
      },
    ];

    const failClosedVectors: Array<{ name: string; input: string; expected: string[] }> = [
      {
        name: 'fail-closed XML DETAIL with spoofed pg_restore: warning:',
        input: [
          'DETAIL:  line 1: StartTag: invalid element name',
          `pg_restore: warning: ${piiL1}`,
          piiL2,
        ].join('\n'),
        expected: ['DETAIL:  [REDACTED]'],
      },
      {
        name: 'fail-closed XML DETAIL with spoofed psql: NOTICE and arbitrary ERROR',
        input: [
          'DETAIL:  line 1: StartTag: invalid element name',
          `psql:stdin:1: NOTICE: ${piiL1}`,
          `psql:<stdin>:1: ERROR:  ${piiL2}`,
          'MORE_RAW_XML_PII',
          'psql:<stdin>:99: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: ['DETAIL:  [REDACTED]', 'psql:<stdin>:99: ERROR:  current transaction is aborted'],
      },
      {
        name: 'fail-closed JSON CONTEXT with spoofed pg_restore: warning: and 2-line trampoline',
        input: [
          'CONTEXT:  JSON data, line 1: {"user": "x',
          `pg_restore: warning: ${piiL1}`,
          'psql:<stdin>:1: ERROR:  current transaction is aborted',
          `WARNING:  ${piiL2}`,
          'MORE_RAW_JSON_PII',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        expected: [
          'CONTEXT:  JSON data, line 1: [REDACTED]',
          'psql:<stdin>:1: ERROR:  current transaction is aborted',
          'pg_restore: error: processing of archive failed',
        ],
      },
      {
        name: 'fail-closed PL/pgSQL CONTEXT with spoofed psql: NOTICE:',
        input: [
          'CONTEXT:  PL/pgSQL function public.my_fn() line 3 at SQL statement',
          `psql:stdin:1: NOTICE: ${piiL1}`,
          piiL2,
          'pg_restore: warning: errors ignored on restore: 1',
        ].join('\n'),
        expected: ['CONTEXT:  [REDACTED]', 'pg_restore: warning: errors ignored on restore: 1'],
      },
    ];

    const collected: string[] = [];
    for (const vec of [...closingBlockVectors, ...failClosedVectors]) {
      const cleaned = sanitizeStderr(vec.input, []);
      collected.push(cleaned);
      expect(cleaned, vec.name).not.toContain(piiL1);
      expect(cleaned, vec.name).not.toContain(piiL2);
      expect(cleaned, vec.name).not.toContain('MORE_RAW_');
      for (const expected of vec.expected) {
        expect(cleaned, vec.name).toContain(expected);
      }
    }

    // Positive check: genuine independent secondary diagnostics with no later matching closer stay visible
    const genuineMultiError = [
      'psql:<stdin>:10: ERROR:  new row for relation "users" violates check constraint "users_bio_check"',
      'DETAIL:  Failing row contains (1, ok).',
      'psql:<stdin>:15: ERROR:  duplicate key value violates unique constraint "users_email_key"',
      'DETAIL:  Key (email)=(alice@example.com) already exists.',
      'psql:<stdin>:20: ERROR:  invalid XML content',
      'DETAIL:  line 1: StartTag: invalid element name',
      '<secret>alice@example.com</secret>',
      'psql:<stdin>:25: ERROR:  current transaction is aborted',
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const genuineClean = sanitizeStderr(genuineMultiError, []);
    expect(genuineClean).not.toContain('alice@example.com');
    expect(genuineClean).not.toContain('<secret>');
    expect(genuineClean).toContain('duplicate key value violates unique constraint [REDACTED]');
    expect(genuineClean).toContain('invalid XML content');
    expect(genuineClean).toContain('psql:<stdin>:25: ERROR:  current transaction is aborted');
    expect(genuineClean).toContain('pg_restore: error: processing of archive failed');

    // Verify rendered JSON, Markdown, and HTML reports contain zero PII
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'bc-r4-01-check',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'r4.sql',
        sizeBytes: 256,
        sha256: '4'.repeat(64),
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
        bootDurationMs: 200,
        restoreDurationMs: 100,
        verificationDurationMs: 10,
        rtoMs: 310,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: collected.join('\n'),
      },
      tables: [],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });
    for (const out of [JSON.stringify(envelope), renderMarkdownReport(envelope), renderHtmlReport(envelope)]) {
      expect(out).not.toContain(piiL1);
      expect(out).not.toContain(piiL2);
      expect(out).toContain('[REDACTED]');
    }
  });

  it('blocks BC-R4-02: zero-spoofing multiline exclusion constraint, quoted/hyphenated FK table names, and inline schema-qualified types', () => {
    const vectors: Array<{ name: string; input: string; expected: string[] }> = [
      {
        name: 'multiline exclusion constraint closing on ).',
        input: [
          'DETAIL:  Key (r)=(a) conflicts with existing key (r)=(first).',
          'WARNING:  PII_SECRET_12345',
          ').',
          'psql:<stdin>:95: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'DETAIL:  Key (r)=([REDACTED]) conflicts with existing key ([REDACTED]).',
          'psql:<stdin>:95: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'multiline exclusion constraint spanning both key values',
        input: [
          'DETAIL:  Key (r)=(first_l1',
          'WARNING:  PII_SECRET_12345',
          ') conflicts with existing key (r)=(second_l1',
          'NOTICE:  PII_SECRET_67890',
          ').',
          'psql:<stdin>:96: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'DETAIL:  Key (r)=([REDACTED])',
          'psql:<stdin>:96: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'multiline FK with hyphenated table name',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          'WARNING:  PII_SECRET_12345',
          ') is not present in table "user-accounts".',
          'psql:<stdin>:97: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'DETAIL:  Key (bio)=([REDACTED])',
          'psql:<stdin>:97: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'multiline FK with spaced, escaped-quote, and schema-qualified table names',
        input: [
          'DETAIL:  Key (bio)=(first) is not present in table "user accounts".',
          'WARNING:  PII_SECRET_12345',
          ') is still referenced from table "my-schema"."my""accounts".',
          'psql:<stdin>:98: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: ['psql:<stdin>:98: ERROR:  current transaction is aborted'],
      },
      {
        name: 'multiline inline value out of range for unquoted schema.type',
        input: [
          'ERROR:  value "123" is out of range for type public.my_domain',
          'WARNING:  PII_SECRET_12345',
          '" is out of range for type public.my_domain',
          'psql:<stdin>:99: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'ERROR:  value "[REDACTED]"',
          'psql:<stdin>:99: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'multiline inline value out of range for quoted schema.type',
        input: [
          'ERROR:  value "123" is out of range for type "my-schema"."my""domain"',
          'WARNING:  PII_SECRET_12345',
          '" is out of range for type "my-schema"."my""domain"',
          'psql:<stdin>:100: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: [
          'ERROR:  value "[REDACTED]"',
          'psql:<stdin>:100: ERROR:  current transaction is aborted',
        ],
      },
      {
        name: 'unclosed inline pattern with needle substring but invalid suffix must NOT clear awaitingClose',
        input: [
          'ERROR:  value "123" is out of range for type invalid extra junk',
          'WARNING:  PII_SECRET_12345',
        ].join('\n'),
        expected: ['ERROR:  value "[REDACTED]"'],
      },
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec.input, []);
      expect(cleaned, vec.name).not.toContain('PII_SECRET_12345');
      expect(cleaned, vec.name).not.toContain('PII_SECRET_67890');
      for (const expected of vec.expected) {
        expect(cleaned, vec.name).toContain(expected);
      }
    }
  });

  it('blocks BC-R4-03: PG 16/17 error templates and >192-char valid quoted "schema"."type" identifiers without ReDoS', () => {
    const qSchema = `"${'a""'.repeat(31)}a"`;
    const qType = `"${'b""'.repeat(31)}b"`;
    expect(`${qSchema}.${qType}`.length).toBeGreaterThan(192);

    const worstCaseSchema = `"${'""'.repeat(63)}"`;
    const worstCaseType = `"${'""'.repeat(63)}"`;

    const vectors = [
      'ERROR:  invalid size: "PII_SECRET_12345"',
      'ERROR:  improper relation name (too many dotted names): a.b.c.PII_SECRET_12345',
      'ERROR:  invalid byte sequence for encoding "UTF8": 0x80 0x81 PII_SECRET_12345',
      'ERROR:  invalid value for parameter "my""param": "PII_SECRET_12345"',
      `ERROR:  invalid input syntax for type ${qSchema}.${qType}: "PII_SECRET_12345"`,
      `ERROR:  invalid input syntax for type ${worstCaseSchema}.${worstCaseType}: "PII_SECRET_12345"`,
      `ERROR:  invalid input value for enum ${qSchema}.${qType}: "PII_SECRET_12345"`,
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec, []);
      expect(cleaned, vec.slice(0, 80)).not.toContain('PII_SECRET_12345');
      expect(cleaned, vec.slice(0, 80)).not.toContain('0x80');
      expect(cleaned, vec.slice(0, 80)).toContain('[REDACTED]');
    }

    // Verify linear performance on adversarial long non-matching inputs
    const startMs = performance.now();
    sanitizeStderr(`DETAIL:  Key (a)=(x${') is not present in table "'.repeat(2000)}`, []);
    sanitizeStderr(`ERROR:  invalid value for parameter "${'""'.repeat(5000)}`, []);
    expect(performance.now() - startMs).toBeLessThan(50);
  });

  it('handles P2-2: truncated legacy backslash-quote + ); and >4096-char dollar-quote tags in O(N) time', () => {
    // Truncated legacy \' + ); in Command was: and STATEMENT:
    const truncCmd = [
      "Command was: INSERT INTO t VALUES ('prefix \\');",
      'pg_restore: warning: PII_SECRET_TRUNC_CMD',
    ].join('\n');
    expect(sanitizeStderr(truncCmd, [])).not.toContain('PII_SECRET_TRUNC_CMD');

    const truncStmt = [
      "STATEMENT:  INSERT INTO t VALUES ('prefix \\');",
      'WARNING:  PII_SECRET_TRUNC_STMT',
    ].join('\n');
    expect(sanitizeStderr(truncStmt, [])).not.toContain('PII_SECRET_TRUNC_STMT');

    // >4096-char dollar-quote tag (6000 chars)
    const longTag = `$${'t'.repeat(6000)}$`;
    const longDollarCmd = [
      `Command was: INSERT INTO t VALUES (${longTag}line1`,
      'pg_restore: warning: PII_SECRET_LONG_DOLLAR',
      `${longTag});`,
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const cleanLongDollar = sanitizeStderr(longDollarCmd, []);
    expect(cleanLongDollar).not.toContain('PII_SECRET_LONG_DOLLAR');
    expect(cleanLongDollar).toContain('Command was: [REDACTED]');
    expect(cleanLongDollar).toContain('pg_restore: error: processing of archive failed');

    // O(N) performance on repeated unterminated long dollar tags
    const perfStart = performance.now();
    sanitizeStderr(`Command was: SELECT ${'$' + 'a'.repeat(50000)} ${('$' + 'b'.repeat(1000)).repeat(50)}`, []);
    expect(performance.now() - perfStart).toBeLessThan(50);
  });

  it('blocks PR #7 Round 1 P1-2: strips suffixes on multiline opening lines so forged table/type/format suffixes never leak PII', () => {
    // Vector A: forged FK table name containing PII on line 1 with multiline continuation
    const vecA = sanitizeStderr(
      'DETAIL:  Key (x)=(foo) is not present in table "user@corp.com SSN:123-45-6789".\nbar) already exists.',
      [],
    );
    expect(vecA).toBe('DETAIL:  Key (x)=([REDACTED])');
    expect(vecA).not.toContain('user@corp.com');
    expect(vecA).not.toContain('123-45-6789');

    // Variant A2: is still referenced from table
    const vecA2 = sanitizeStderr(
      'DETAIL:  Key (x)=(foo) is still referenced from table "user@corp.com SSN:123-45-6789".\nbar) is still referenced from table "orgs".',
      [],
    );
    expect(vecA2).toBe('DETAIL:  Key (x)=([REDACTED])');

    // Vector B: forged long quoted type name containing PII on line 1 with multiline continuation
    const vecB = sanitizeStderr(
      `ERROR:  value "foo" is out of range for type "${'A'.repeat(70)}SSN123456789"\nbar" is out of range for type integer`,
      [],
    );
    expect(vecB).toBe('ERROR:  value "[REDACTED]"');
    expect(vecB).not.toContain('SSN123456789');

    // Variant B2: forged unquoted type name, format string, and timezone abbreviation
    const vecB2 = sanitizeStderr(
      'ERROR:  value "foo" is out of range for type PII_SECRET_12345\nbar" is out of range for type integer',
      [],
    );
    expect(vecB2).toBe('ERROR:  value "[REDACTED]"');
    expect(vecB2).not.toContain('PII_SECRET_12345');

    const vecB3 = sanitizeStderr(
      'ERROR:  invalid value "foo" for "PII_12345"\nbar" for "YYYY"',
      [],
    );
    expect(vecB3).toBe('ERROR:  invalid value "[REDACTED]"');
    expect(vecB3).not.toContain('PII_12345');

    const vecB4 = sanitizeStderr(
      'ERROR:  time zone abbreviation "foo" is not used in time zone "PII_TZ_SECRET"\nbar" is not recognized',
      [],
    );
    expect(vecB4).toBe('ERROR:  time zone abbreviation "[REDACTED]"');
    expect(vecB4).not.toContain('PII_TZ_SECRET');

    // Single-line valid diagnostics still preserve strict table/type identifiers, while hyphenated forged table names like "SSN-123-45-6789" are redacted
    expect(
      sanitizeStderr('DETAIL:  Key (x)=(foo) is not present in table "users".', []),
    ).toBe('DETAIL:  Key (x)=([REDACTED]) is not present in table "users".');
    expect(
      sanitizeStderr('DETAIL:  Key (x)=(foo) is not present in table "public"."users".', []),
    ).toBe('DETAIL:  Key (x)=([REDACTED]) is not present in table "public"."users".');
    expect(
      sanitizeStderr('DETAIL:  Key (x)=(foo) is not present in table "SSN-123-45-6789".', []),
    ).toBe('DETAIL:  Key (x)=([REDACTED])');
    expect(
      sanitizeStderr('ERROR:  value "123" is out of range for type public.my_domain', []),
    ).toBe('ERROR:  value "[REDACTED]" is out of range for type public.my_domain');
  });

  it('blocks PR #7 Round 1 P1-3: prevents fail-closed downgrade, attacker-controlled whitelist echoes, and reverse-scan same-kind opener resets', () => {
    // 1. Fail-closed downgrade to 'normal' must never happen
    const downgradeVectors = [
      [
        'DETAIL:  line 1: StartTag: invalid element name',
        'psql:stdin:1: ERROR:  duplicate key value violates unique constraint "a"',
        'WARNING:  LEAKED_PII_DOWNGRADE_1',
        'MORE_RAW_PII_1',
      ].join('\n'),
      [
        'CONTEXT:  JSON data, line 1: {"k": "v',
        'psql:stdin:1: ERROR:  invalid size: "x"',
        'WARNING:  LEAKED_PII_DOWNGRADE_2',
        'MORE_RAW_PII_2',
      ].join('\n'),
      [
        'DETAIL:  line 1: StartTag: invalid element name',
        'psql:<stdin>:1: ERROR:  new row for relation "users" violates check constraint',
        'WARNING:  LEAKED_PII_DOWNGRADE_3',
      ].join('\n'),
    ];
    for (const vec of downgradeVectors) {
      const cleaned = sanitizeStderr(vec, []);
      expect(cleaned).not.toContain('LEAKED_PII_');
      expect(cleaned).not.toContain('MORE_RAW_PII_');
    }

    // 2a/2b/2c. Whitelist must never echo attacker-controlled filenames, table names, type names, or constraint names
    const echoFilename = sanitizeStderr(
      [
        'DETAIL:  line 1: StartTag: invalid element name',
        'psql:SSN_123_45_6789_USER@EXAMPLE.COM:1: ERROR:  current transaction is aborted',
        'WARNING:  LEAKED_AFTER_FILENAME',
      ].join('\n'),
      [],
    );
    expect(echoFilename).not.toContain('SSN_123_45_6789');
    expect(echoFilename).not.toContain('USER@EXAMPLE.COM');
    expect(echoFilename).not.toContain('LEAKED_AFTER_FILENAME');

    const echoCopyTable = sanitizeStderr(
      [
        'DETAIL:  line 1: StartTag: invalid element name',
        'pg_restore: error: COPY failed for table "SSN_123_45_6789_TABLE": ERROR:  current transaction is aborted',
        'WARNING:  LEAKED_AFTER_COPY_TABLE',
      ].join('\n'),
      [],
    );
    expect(echoCopyTable).not.toContain('SSN_123_45_6789_TABLE');
    expect(echoCopyTable).not.toContain('LEAKED_AFTER_COPY_TABLE');
    expect(echoCopyTable).toContain('COPY failed for table [REDACTED]');

    const echoTypeName = sanitizeStderr(
      [
        'CONTEXT:  JSON data, line 1: {"k": "v',
        `psql:stdin:1: ERROR:  invalid input syntax for type "${'X'.repeat(80)}SSN_TYPE_LEAK": "val"`,
        'WARNING:  LEAKED_AFTER_TYPE',
      ].join('\n'),
      [],
    );
    expect(echoTypeName).not.toContain('SSN_TYPE_LEAK');
    expect(echoTypeName).not.toContain('LEAKED_AFTER_TYPE');
    expect(echoTypeName).toContain('invalid input syntax for type [REDACTED]: "[REDACTED]"');

    const echoConstraintName = sanitizeStderr(
      [
        'DETAIL:  line 1: StartTag: invalid element name',
        'psql:<stdin>:1: ERROR:  duplicate key value violates unique constraint "PII_CONSTRAINT_LEAK"',
      ].join('\n'),
      [],
    );
    expect(echoConstraintName).not.toContain('PII_CONSTRAINT_LEAK');
    expect(echoConstraintName).toContain('duplicate key value violates unique constraint [REDACTED]');

    // Genuine independent secondary diagnostics in fail-closed mode still appear safely redacted
    const genuineFailClosed = sanitizeStderr(
      [
        'ERROR:  invalid XML content',
        'DETAIL:  line 1: StartTag: invalid element name',
        '<secret>alice@example.com</secret>',
        'psql:<stdin>:25: ERROR:  current transaction is aborted',
        'pg_restore: error: processing of archive failed',
      ].join('\n'),
      [],
    );
    expect(genuineFailClosed).not.toContain('alice@example.com');
    expect(genuineFailClosed).toContain('psql:<stdin>:25: ERROR:  current transaction is aborted');
    expect(genuineFailClosed).toContain('pg_restore: error: processing of archive failed');

    // 3. Reverse-scan same-kind opener resets across all 5 closing-block kinds (both before and after leaked lines)
    const sameKindBypassVectors: Array<{ name: string; input: string }> = [
      {
        name: 'DETAIL: Key with embedded closed psql: DETAIL: Key after leaked line',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          'psql:stdin:2: ERROR:  LEAKED_PII_KEY_1',
          'psql:stdin:1: DETAIL:  Key (a)=(b) already exists.',
          ') already exists.',
        ].join('\n'),
      },
      {
        name: 'DETAIL: Key with embedded closed psql: DETAIL: Key before leaked line',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          'psql:PII_FILENAME_KEY:1: DETAIL:  Key (PII_COL_KEY)=(b) already exists.',
          'psql:stdin:2: ERROR:  LEAKED_PII_KEY_2',
          ') already exists.',
        ].join('\n'),
      },
      {
        name: 'DETAIL: Key with embedded unclosed spoofed psql: DETAIL: Key',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          'WARNING:  LEAKED_PII_KEY_3',
          'psql:stdin:1: DETAIL:  Key (PII_COL_KEY_3)=(unclosed',
          ') already exists.',
        ].join('\n'),
      },
      {
        name: 'trailing-quote with embedded closed psql: ERROR: trailing-quote',
        input: [
          'ERROR:  invalid input syntax for type integer: "first"',
          'psql:stdin:2: ERROR:  LEAKED_PII_TQ_1',
          'psql:stdin:1: ERROR:  invalid input syntax for type integer: "a"',
          '"',
        ].join('\n'),
      },
      {
        name: 'trailing-quote with embedded UNCLOSED psql: ERROR: trailing-quote',
        input: [
          'ERROR:  invalid input syntax for type integer: "first"',
          'WARNING:  LEAKED_PII_TQ_UNCLOSED',
          'psql:<stdin>:1: ERROR:  invalid input syntax for type "PII_COL_TQ": "unclosed',
          '"',
        ].join('\n'),
      },
      {
        name: 'Failing row contains with embedded closed and unclosed psql:/bare DETAIL: Failing row',
        input: [
          'DETAIL:  Failing row contains (1, ok)).',
          'psql:stdin:2: ERROR:  LEAKED_PII_FR_1',
          'psql:stdin:1: DETAIL:  Failing row contains (2, fake).',
          'DETAIL:  Failing row contains (3, unclosed',
          ').',
        ].join('\n'),
      },
      {
        name: 'CONTEXT: COPY with embedded closed/unclosed COPY and cross-kind unclosed trailing-quote',
        input: [
          'CONTEXT:  COPY public.users, line 4: "ok"',
          'psql:stdin:2: ERROR:  LEAKED_PII_COPY_1',
          'psql:stdin:1: CONTEXT:  COPY public.users, line 5: "fake"',
          'psql:<stdin>:1: ERROR:  invalid input value for enum role: "unclosed',
          '"',
        ].join('\n'),
      },
      {
        name: 'inline-pattern with embedded closed and unclosed psql:/bare ERROR: value',
        input: [
          'ERROR:  value "123" is out of range for type integer',
          'psql:stdin:2: ERROR:  LEAKED_PII_INLINE_1',
          'psql:stdin:1: ERROR:  value "456" is out of range for type integer',
          'psql:<stdin>:1: ERROR:  value "unclosed',
          '" is out of range for type integer',
        ].join('\n'),
      },
    ];

    for (const vec of sameKindBypassVectors) {
      const cleaned = sanitizeStderr(vec.input, []);
      expect(cleaned, vec.name).not.toContain('LEAKED_PII_');
      expect(cleaned, vec.name).not.toContain('PII_FILENAME_');
      expect(cleaned, vec.name).not.toContain('PII_COL_');
    }
  });

  it('blocks BC-29R2-01: prevents Command was: -> pg_restore: escape from fail-closed XML DETAIL and JSON CONTEXT blocks', () => {
    const vectors: Array<{ name: string; input: string }> = [
      {
        name: 'XML DETAIL + Command was: + pg_restore: warning PII',
        input: [
          'ERROR:  invalid XML content',
          'DETAIL:  line 1: StartTag: invalid element name',
          '<record>',
          'Command was: SELECT 1;',
          'pg_restore: warning: alice@corp.example',
          'raw_customer_ssn=SSN-123-45-6789',
          '</record>',
        ].join('\n'),
      },
      {
        name: 'JSON CONTEXT + Command was: + pg_restore: warning PII',
        input: [
          'ERROR:  invalid input syntax for type json',
          'CONTEXT:  JSON data, line 1: {"user": "x',
          'Command was: SELECT 1;',
          'pg_restore: warning: alice@corp.example',
          'raw_customer_ssn=SSN-123-45-6789',
          '"}',
        ].join('\n'),
      },
      {
        name: 'XML DETAIL + Command was: + safe pg_restore summary followed by raw PII must stay fail-closed',
        input: [
          'ERROR:  invalid XML content',
          'DETAIL:  line 1: StartTag: invalid element name',
          '<record>',
          'Command was: SELECT 1;',
          'pg_restore: warning: errors ignored on restore: 1',
          'WARNING:  alice@corp.example',
          'raw_customer_ssn=SSN-123-45-6789',
        ].join('\n'),
      },
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec.input, []);
      expect(cleaned, vec.name).not.toContain('alice@corp.example');
      expect(cleaned, vec.name).not.toContain('SSN-123-45-6789');
      expect(cleaned, vec.name).not.toContain('<record>');
      expect(cleaned, vec.name).toContain('[REDACTED]');

      // Confirm zero PII in rendered JSON, Markdown, and HTML reports
      const pair = generateEd25519KeyPair();
      const envelope = buildAndSignVerificationReport({
        label: 'bc-29r2-01',
        frameworks: ['SOC2-A1.3'],
        backup: {
          fileName: 'r2.sql',
          sizeBytes: 128,
          sha256: '1'.repeat(64),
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
          verificationDurationMs: 10,
          rtoMs: 210,
          rtoTargetSeconds: null,
        },
        restore: { success: false, exitCode: 3, errorSummary: cleaned },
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
        expect(rendered, vec.name).not.toContain('alice@corp.example');
        expect(rendered, vec.name).not.toContain('SSN-123-45-6789');
      }
    }

    // Legitimate pg_restore summary line after Command was: inside XML DETAIL is still preserved safely
    const safeOut = sanitizeStderr(vectors[2]!.input, []);
    expect(safeOut).toContain('Command was: [REDACTED]');
    expect(safeOut).toContain('pg_restore: warning: errors ignored on restore: 1');
  });

  it('blocks BC-29R2-02: uniformly redacts all bare column-0 DETAIL:/CONTEXT: payloads inside fail-closed DETAIL and CONTEXT blocks', () => {
    const barePayloads = [
      'DETAIL:  Key (alice@corp.example SSN-123-45-6789)=(x) already exists.',
      'CONTEXT:  COPY "alice@corp.example", line 1, column "SSN-123-45-6789": "x"',
      'CONTEXT:  COPY alice_ssn_table, line 1, column ssn_secret_col: "x"',
      'DETAIL:  Expected alice@corp.example, but found "x".',
      'DETAIL:  invalid input syntax for type alice@corp.example: "x"',
      'DETAIL:  trailing junk after SSN-123-45-6789 at or near "x"',
      'HINT:  alice@corp.example SSN-123-45-6789',
      'ERROR:  alice@corp.example SSN-123-45-6789',
      'WARNING:  alice@corp.example SSN-123-45-6789',
    ];

    const failClosedOpeners: Array<{ name: string; lines: string[] }> = [
      {
        name: 'fail-closed XML DETAIL',
        lines: [
          'ERROR:  invalid XML content',
          'DETAIL:  line 1: StartTag: invalid element name',
        ],
      },
      {
        name: 'fail-closed JSON CONTEXT',
        lines: [
          'ERROR:  invalid input syntax for type json',
          'CONTEXT:  JSON data, line 1: {"k": "v',
        ],
      },
    ];

    for (const opener of failClosedOpeners) {
      for (const payload of barePayloads) {
        const input = [...opener.lines, payload, 'trailing_raw_SSN-123-45-6789'].join('\n');
        const cleaned = sanitizeStderr(input, []);
        expect(cleaned, `${opener.name} + ${payload}`).not.toContain('alice@corp.example');
        expect(cleaned, `${opener.name} + ${payload}`).not.toContain('SSN-123-45-6789');
        expect(cleaned, `${opener.name} + ${payload}`).not.toContain('alice_ssn_table');
        expect(cleaned, `${opener.name} + ${payload}`).not.toContain('ssn_secret_col');
      }
    }
  });

  it('blocks BC-29R2-03: prevents reverse-scan opener-skip bypasses across all 5 multiline block classes, fake-close suffixes, and mid-block WARNING/HINT/NOTICE', () => {
    const vectors: Array<{ name: string; input: string }> = [
      // 1. detail-key + fake-close ") already exists." + bare opener closing line
      {
        name: 'detail-key + fake already exists + bare Failing row opener closer',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'DETAIL:  Failing row contains (y) already exists.',
        ].join('\n'),
      },
      // 2. detail-key + fake-close ") already exists." + psql:-prefixed opener closing line
      {
        name: 'detail-key + fake already exists + psql: Failing row opener closer',
        input: [
          'DETAIL:  Key (bio)=(first) already exists.',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'psql:stdin:1: DETAIL:  Failing row contains (y) already exists.',
        ].join('\n'),
      },
      // 3. detail-key + fake-close `) is not present in table "<PII>".` + bare/tool opener closing line
      {
        name: 'detail-key + fake FK table PII suffix + bare Failing row opener closer',
        input: [
          'DETAIL:  Key (bio)=(first) is not present in table "alice@corp.example".',
          'WARNING:  SSN-123-45-6789',
          'DETAIL:  Failing row contains (y) already exists.',
        ].join('\n'),
      },
      {
        name: 'detail-key + fake FK table PII suffix + psql: Failing row opener closer',
        input: [
          'DETAIL:  Key (bio)=(first) is not present in table "SSN-123-45-6789".',
          'HINT:  alice@corp.example',
          'psql:stdin:1: DETAIL:  Failing row contains (y) already exists.',
        ].join('\n'),
      },
      // 4. detail-key + same-kind valid complete closer + mid-block WARNING/HINT/NOTICE
      {
        name: 'detail-key + same-kind complete closer + WARNING/HINT/NOTICE',
        input: [
          'DETAIL:  Key (bio)=(first) is not present in table "alice@corp.example".',
          'WARNING:  alice@corp.example',
          'HINT:  SSN-123-45-6789',
          'NOTICE:  bob@corp.example',
          'DETAIL:  Key (x)=(y) already exists.',
        ].join('\n'),
      },
      // 5. failing-row + fake-close + mismatched opener closer & same-kind closer
      {
        name: 'failing-row + fake close + bare DETAIL Key mismatched closer',
        input: [
          'DETAIL:  Failing row contains (1, ok)).',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'DETAIL:  Key (a)=(b).',
        ].join('\n'),
      },
      {
        name: 'failing-row + fake close + psql: trailing-quote mismatched closer',
        input: [
          'DETAIL:  Failing row contains (1, ok)).',
          'NOTICE:  alice@corp.example SSN-123-45-6789',
          'psql:stdin:1: ERROR:  invalid input syntax for type integer: "x").',
        ].join('\n'),
      },
      {
        name: 'failing-row + same-kind complete closer + WARNING/HINT/NOTICE',
        input: [
          'DETAIL:  Failing row contains (1, ok).',
          'WARNING:  alice@corp.example',
          'HINT:  SSN-123-45-6789',
          'NOTICE:  bob@corp.example',
          'DETAIL:  Failing row contains (2, end).',
        ].join('\n'),
      },
      // 6. copy-quote + fake-close + bare/tool opener closing line
      {
        name: 'copy-quote + fake close + bare Failing row opener ending in quote',
        input: [
          'CONTEXT:  COPY public.users, line 4: "ok"',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'DETAIL:  Failing row contains (1, "end"',
        ].join('\n'),
      },
      {
        name: 'copy-quote + fake close + psql: Failing row opener ending in quote',
        input: [
          'CONTEXT:  COPY public.users, line 4: "ok"',
          'HINT:  alice@corp.example SSN-123-45-6789',
          'psql:stdin:1: DETAIL:  Failing row contains (1, "end"',
        ].join('\n'),
      },
      // 7. trailing-quote + fake-close + bare/tool opener closing line
      {
        name: 'trailing-quote + fake close + bare Failing row opener ending in quote',
        input: [
          'ERROR:  invalid input syntax for type integer: "ok"',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'DETAIL:  Failing row contains (1, "end"',
        ].join('\n'),
      },
      {
        name: 'trailing-quote + fake close + psql: DETAIL Key opener ending in quote',
        input: [
          'ERROR:  invalid input syntax for type integer: "ok"',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'psql:stdin:1: DETAIL:  Key (a)=(b"',
        ].join('\n'),
      },
      // 8. inline-pattern + fake-close + bare/tool opener closing line
      {
        name: 'inline-pattern + fake close + bare Failing row opener ending in inline suffix',
        input: [
          'ERROR:  value "123" is out of range for type integer',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'DETAIL:  Failing row contains (1, " is out of range for type integer',
        ].join('\n'),
      },
      {
        name: 'inline-pattern + fake close + psql: Failing row opener ending in inline suffix',
        input: [
          'ERROR:  value "123" is out of range for type integer',
          'WARNING:  alice@corp.example SSN-123-45-6789',
          'psql:stdin:1: DETAIL:  Failing row contains (1, " is out of range for type integer',
        ].join('\n'),
      },
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec.input, []);
      expect(cleaned, vec.name).not.toContain('alice@corp.example');
      expect(cleaned, vec.name).not.toContain('SSN-123-45-6789');
      expect(cleaned, vec.name).not.toContain('bob@corp.example');
    }
  });

  it('implements R2 P2 hardenings: bare PG 16/17 float out-of-range (P2-1), ECMA-48 nF ESC stripping (P2-2), >512-char psql paths (P2-3), and truncated maxCapture fail-closed (P2-6)', () => {
    // P2-1: PG 16/17 bare "<num>" is out of range for type real|double precision
    expect(
      sanitizeStderr('ERROR:  "1e500" is out of range for type double precision', []),
    ).toBe('ERROR:  "[REDACTED]" is out of range for type double precision');
    expect(
      sanitizeStderr('ERROR:  "1e50" is out of range for type real', []),
    ).toBe('ERROR:  "[REDACTED]" is out of range for type real');
    const multilineFloat = sanitizeStderr(
      [
        'ERROR:  "1e500',
        'WARNING:  alice@corp.example SSN-123-45-6789',
        '" is out of range for type double precision',
      ].join('\n'),
      [],
    );
    expect(multilineFloat).toBe('ERROR:  "[REDACTED]"');
    expect(multilineFloat).not.toContain('alice@corp.example');
    expect(multilineFloat).not.toContain('SSN-123-45-6789');
    // Non-matching errors starting with a double-quoted identifier remain untouched
    expect(sanitizeStderr('ERROR:  "users" is a view', [])).toBe('ERROR:  "users" is a view');

    // P2-2: 3-byte ECMA-48 nF ESC sequences (\x1b[ -/]+[0-~]) stripped before parsing
    for (const seq of ['\x1b(B', '\x1b(0', '\x1b#8', '\x1b)0']) {
      const cleaned = sanitizeStderr(
        `${seq}DETAIL:  Failing row contains (1, alice@corp.example).`,
        [],
      );
      expect(cleaned).toBe('DETAIL:  Failing row contains ([REDACTED]).');
      expect(cleaned).not.toContain('alice@corp.example');
    }

    // P2-3: long >512-char psql:<path>:<line>: prefixes still detect and redact inner tags
    const longPath = `/${'nested_dir/'.repeat(60)}restore.sql`;
    expect(longPath.length).toBeGreaterThan(600);
    const longPsqlDetail = sanitizeStderr(
      `psql:${longPath}:42: DETAIL:  Key (email)=(alice@corp.example) already exists.`,
      [],
    );
    expect(longPsqlDetail).not.toContain('alice@corp.example');
    expect(longPsqlDetail).toContain('DETAIL:  Key (email)=([REDACTED]) already exists.');

    const longPsqlError = sanitizeStderr(
      `psql:${longPath}:99: ERROR:  invalid input syntax for type integer: "SSN-123-45-6789"`,
      [],
    );
    expect(longPsqlError).not.toContain('SSN-123-45-6789');
    expect(longPsqlError).toContain('ERROR:  invalid input syntax for type integer: "[REDACTED]"');

    // P2-6: truncated maxCapture mid-multiline DETAIL: Key and Command was: stay fail-closed
    const truncatedMidKey = sanitizeStderr(
      [
        'psql:<stdin>:1: ERROR:  duplicate key value violates unique constraint "users_bio_key"',
        'DETAIL:  Key (bio)=(first) is not present in table "users".',
        'WARNING:  alice@corp.example',
        'ERROR:  SSN-123-45-6789',
        'CONTEXT:  COPY "bob@corp.example", line 1: "x"',
      ].join('\n'),
      [],
      { truncated: true },
    );
    expect(truncatedMidKey).not.toContain('users"');
    expect(truncatedMidKey).not.toContain('alice@corp.example');
    expect(truncatedMidKey).not.toContain('SSN-123-45-6789');
    expect(truncatedMidKey).not.toContain('bob@corp.example');
    expect(truncatedMidKey).toContain('DETAIL:  Key (bio)=([REDACTED])');

    const truncatedCmd = sanitizeStderr(
      [
        'Command was: SELECT 1;',
        'pg_restore: warning: alice@corp.example',
        'raw_row=SSN-123-45-6789',
      ].join('\n'),
      [],
      { truncated: true },
    );
    expect(truncatedCmd).toBe('Command was: [REDACTED]');
    expect(truncatedCmd).not.toContain('alice@corp.example');
    expect(truncatedCmd).not.toContain('SSN-123-45-6789');
  });

  it('blocks PR #8 Round 1 P1 #1 and P1 #2: same-kind/cross-kind bare opener closers across all 5 multiline classes and fail-closed DETAIL: Key / Failing row transitions', () => {
    const vectors: Array<{ name: string; input: string }> = [
      // P1 #1 PoC 1: trailing-quote with same-kind bare ERROR closer
      {
        name: 'P1 #1 trailing-quote + same-kind bare ERROR closer',
        input: [
          'psql:<stdin>:1: ERROR:  invalid input syntax for type integer: "1"',
          'WARNING:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'ERROR:  invalid input syntax for type integer: "2"',
        ].join('\n'),
      },
      // P1 #1 PoC 2: copy-quote (59 bytes) with same-kind bare CONTEXT: COPY closer
      {
        name: 'P1 #1 copy-quote + same-kind bare CONTEXT COPY closer',
        input: [
          'CONTEXT:  COPY public.users, line 4, column bio: "x"',
          'WARNING:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'CONTEXT:  COPY a, line 1: "y"',
        ].join('\n'),
      },
      // P1 #1 PoC 3: inline-pattern (including P2-1 bare float) with same-kind bare ERROR closer
      {
        name: 'P1 #1 inline-pattern bare float real -> double precision closer',
        input: [
          'ERROR:  "1" is out of range for type real',
          'WARNING:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'ERROR:  "2" is out of range for type double precision',
        ].join('\n'),
      },
      // P1 #1 PoC 4a: detail-key + psql:<stdin>:1: ERROR PII + same-kind bare DETAIL Key closer
      {
        name: 'P1 #1 detail-key + psql:<stdin>:1: ERROR PII + bare DETAIL Key closer',
        input: [
          'psql:<stdin>:1: ERROR:  duplicate key value violates unique constraint "users_bio_key"',
          'DETAIL:  Key (bio)=(fake) already exists.',
          'psql:<stdin>:1: ERROR:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'DETAIL:  Key (a)=(b) already exists.',
        ].join('\n'),
      },
      // P1 #1 PoC 4b: failing-row + psql:<stdin>:1: ERROR PII + same-kind bare Failing row closer
      {
        name: 'P1 #1 failing-row + psql:<stdin>:1: ERROR PII + bare Failing row closer',
        input: [
          'psql:<stdin>:1: ERROR:  new row for relation "users" violates check constraint "users_bio_check"',
          'DETAIL:  Failing row contains (1, fake).',
          'psql:<stdin>:1: ERROR:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'DETAIL:  Failing row contains (x).',
        ].join('\n'),
      },
      // P1 #1 cross-kind closers
      {
        name: 'P1 #1 cross-kind trailing-quote ending with bare CONTEXT COPY',
        input: [
          'ERROR:  invalid input syntax for type integer: "1"',
          'WARNING:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'CONTEXT:  COPY t, line 1: "x"',
        ].join('\n'),
      },
      {
        name: 'P1 #1 cross-kind copy-quote ending with bare ERROR invalid value for YYYY',
        input: [
          'CONTEXT:  COPY public.users, line 4: "1"',
          'WARNING:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'ERROR:  invalid value "x" for "YYYY"',
        ].join('\n'),
      },
      {
        name: 'P1 #1 cross-kind failing-row ending with bare DETAIL Key conflicts',
        input: [
          'DETAIL:  Failing row contains (1, fake).',
          'psql:<stdin>:1: ERROR:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'DETAIL:  Key (a)=(b) conflicts with existing key (a)=(c).',
        ].join('\n'),
      },
      // P1 #1 tool-prefixed same-kind closer still blocked by forward fail-closed allowlist
      {
        name: 'P1 #1 tool-prefixed trailing-quote + middle psql ERROR PII + tool-prefixed closer',
        input: [
          'psql:<stdin>:1: ERROR:  invalid input syntax for type integer: "1"',
          'psql:<stdin>:1: ERROR:  alice@corp.example',
          'raw_row=SSN-123-45-6789',
          'psql:<stdin>:2: ERROR:  invalid input syntax for type integer: "2"',
        ].join('\n'),
      },
      // P1 #2 PoC 1: bare DETAIL:/CONTEXT: after DETAIL: Key and DETAIL: Failing row
      {
        name: 'P1 #2 bare DETAIL Expected after DETAIL Key',
        input: [
          'DETAIL:  Key (bio)=(fake) already exists.',
          'DETAIL:  Expected alice@corp.example, but found "x"',
        ].join('\n'),
      },
      {
        name: 'P1 #2 bare CONTEXT COPY PII after DETAIL Key',
        input: [
          'DETAIL:  Key (bio)=(fake) already exists.',
          'CONTEXT:  COPY "alice@corp.example", line 1, column "SSN-123-45-6789": "x"',
        ].join('\n'),
      },
      {
        name: 'P1 #2 bare DETAIL invalid input syntax after DETAIL Failing row',
        input: [
          'DETAIL:  Failing row contains (1, fake).',
          'DETAIL:  invalid input syntax for type alice@corp.example: "x"',
        ].join('\n'),
      },
      {
        name: 'P1 #2 bare DETAIL trailing junk after DETAIL Failing row',
        input: [
          'DETAIL:  Failing row contains (1, fake).',
          'DETAIL:  trailing junk after SSN-123-45-6789 at or near "x"',
        ].join('\n'),
      },
      // P1 #2 PoC 2: arbitrary-path psql:<PII>:1: ERROR: after DETAIL Key and Failing row
      {
        name: 'P1 #2 arbitrary-path psql:<PII>:1: ERROR after DETAIL Key',
        input: [
          'DETAIL:  Key (bio)=(fake) already exists.',
          'psql:alice@corp.example:1: ERROR:  SSN-123-45-6789',
        ].join('\n'),
      },
      {
        name: 'P1 #2 arbitrary-path psql:<PII>:1: ERROR after DETAIL Failing row',
        input: [
          'DETAIL:  Failing row contains (1, fake).',
          'psql:alice@corp.example:1: ERROR:  SSN-123-45-6789',
        ].join('\n'),
      },
      // P1 #2 PoC 3: DETAIL Key + Command was: + psql:<stdin>:1: ERROR PII (with and without closer)
      {
        name: 'P1 #2 DETAIL Key + Command was: + psql:<stdin>:1: ERROR PII + closer',
        input: [
          'DETAIL:  Key (bio)=(fake) already exists.',
          'Command was: SELECT 1;',
          'psql:<stdin>:1: ERROR:  alice@corp.example',
          'raw=SSN-123-45-6789',
          'DETAIL:  Key (a)=(b) already exists.',
        ].join('\n'),
      },
      {
        name: 'P1 #2 DETAIL Key + Command was: + psql:<stdin>:1: ERROR PII (no closer)',
        input: [
          'DETAIL:  Key (bio)=(fake) already exists.',
          'Command was: SELECT 1;',
          'psql:<stdin>:1: ERROR:  alice@corp.example',
          'raw=SSN-123-45-6789',
        ].join('\n'),
      },
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec.input, []);
      expect(cleaned, vec.name).not.toContain('alice@corp.example');
      expect(cleaned, vec.name).not.toContain('SSN-123-45-6789');
      expect(cleaned, vec.name).toContain('[REDACTED]');
    }
  });
});

describe('hardened Docker run & read-only psql execution args', () => {
  it('hardens docker run with no-new-privileges, pids-limit, --network none, and env-inherited POSTGRES_PASSWORD', () => {
    const args = buildDockerRunArgs({
      pgImage: 'postgres:16-alpine',
      keepContainer: false,
      containerName: 'backupcert-test123',
    });

    expect(args).toContain('--network');
    expect(args[args.indexOf('--network') + 1]).toBe('none');
    expect(args).toContain('--security-opt=no-new-privileges:true');
    expect(args).toContain('--pids-limit');
    expect(args[args.indexOf('--pids-limit') + 1]).toBe(String(CONTAINER_PIDS_LIMIT));
    expect(args).toContain('--memory');
    expect(args[args.indexOf('--memory') + 1]).toBe(CONTAINER_MEMORY_LIMIT);
    expect(args).toContain('--memory-swap');
    expect(args[args.indexOf('--memory-swap') + 1]).toBe(CONTAINER_MEMORY_SWAP_LIMIT);
    expect(args).toContain('--cap-drop=ALL');
    for (const cap of CONTAINER_REQUIRED_CAPS) {
      const capIdx = args.indexOf(cap);
      expect(capIdx).toBeGreaterThan(0);
      expect(args[capIdx - 1]).toBe('--cap-add');
    }
    expect(args).toContain('POSTGRES_PASSWORD');
    expect(args.some((a) => a.startsWith('POSTGRES_PASSWORD='))).toBe(false);

    expect(() =>
      buildDockerRunArgs({ pgImage: '-v', keepContainer: false, containerName: 'c1' }),
    ).toThrow();
    expect(() =>
      buildDockerRunArgs({ pgImage: '--privileged', keepContainer: false, containerName: 'c1' }),
    ).toThrow();
    expect(() =>
      buildDockerRunArgs({ pgImage: 'postgres:16 --rm', keepContainer: false, containerName: 'c1' }),
    ).toThrow();
    expect(() =>
      buildDockerRunArgs({ pgImage: 'postgres:16\x07alpine', keepContainer: false, containerName: 'c1' }),
    ).toThrow();
  });

  it('uses -u postgres, least-privilege role, -c (never stdin -i), env-inherited PGPASSWORD, PGOPTIONS, and preserves trailing -- comments', () => {
    const args = buildReadOnlyPsqlArgs({
      containerId: 'cid123',
      user: 'backupcert_ro_abcd1234',
      password: 'ro_secret_password',
      sql: 'SELECT count(*) > 0 FROM public.users -- sanity check',
      statementTimeoutMs: 15000,
    });

    // Must run docker exec as non-root postgres user and never leak password into argv
    expect(args).toContain('-u');
    expect(args[args.indexOf('-u') + 1]).toBe('postgres');
    expect(args).toContain('PGPASSWORD');
    expect(args.some((a) => a.includes('ro_secret_password'))).toBe(false);
    expect(args.some((a) => a.startsWith('PGPASSWORD='))).toBe(false);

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

    // Defensive 32-bit signed clamping of statement_timeout (BC-FZ-06)
    const clampedArgs = buildReadOnlyPsqlArgs({
      containerId: 'cid123',
      user: 'backupcert_ro_abcd1234',
      sql: 'SELECT 1',
      statementTimeoutMs: 9_999_999_999,
    });
    expect(clampedArgs).toContain(
      'PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=2147483647',
    );

    // P2-4: internal superuser queries pin search_path=pg_catalog and qualify pg_catalog.* objects
    const catalogArgs = buildReadOnlyPsqlArgs({
      containerId: 'cid123',
      user: 'postgres',
      sql: 'SELECT pg_catalog.version()',
      statementTimeoutMs: 10000,
      searchPath: 'pg_catalog',
    });
    expect(catalogArgs).toContain(
      'PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=10000 -c role=none -c search_path=pg_catalog',
    );
    for (const sql of [INVENTORY_WITH_XPATH_SQL, INVENTORY_METADATA_ONLY_SQL]) {
      expect(sql).toContain('pg_catalog.json_agg');
      expect(sql).toContain('pg_catalog.pg_class');
      expect(sql).toContain('pg_catalog.pg_namespace');
      expect(sql).toContain('pg_catalog.pg_attribute');
      expect(sql).toContain('pg_catalog.count');
    }
    expect(INVENTORY_WITH_XPATH_SQL).toContain('pg_catalog.xpath');
    expect(INVENTORY_WITH_XPATH_SQL).toContain('pg_catalog.query_to_xml');
    expect(INVENTORY_WITH_XPATH_SQL).toContain('pg_catalog.format');
  });

  it('safely quotes PostgreSQL identifiers and rejects NUL bytes', () => {
    expect(quotePgIdentifier('users')).toBe('"users"');
    expect(quotePgIdentifier('weird"name\n\\! id')).toBe('"weird""name\n\\! id"');
    expect(() => quotePgIdentifier('bad\0name')).toThrow();
  });
});

describe('TOCTOU-free FileHandle stream hashing', () => {
  it('computes exact SHA-256 while streaming plain, gzipped, and replaced-on-disk files and handles early abort', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-toctou-'));
    try {
      const sqlPath = path.join(tmpDir, 'backup.sql');
      const originalPayload = Buffer.from(
        `CREATE TABLE t(id INT);\n${'INSERT INTO t VALUES (1);\n'.repeat(4000)}`,
        'utf8',
      );
      await fsp.writeFile(sqlPath, originalPayload);
      const expectedPlain = await sha256File(sqlPath);

      // Open once, then atomically replace the file at sqlPath to simulate a TOCTOU swap
      const fh = await fsp.open(sqlPath, 'r');
      try {
        const swappedPath = path.join(tmpDir, 'swapped.sql');
        await fsp.writeFile(swappedPath, 'SELECT 999; -- attacker swap\n');
        await fsp.rename(swappedPath, sqlPath);

        // Stream from the held FileHandle -> must read and hash the original inode identically
        const received: Buffer[] = [];
        const sink = new Writable({
          write(chunk: Buffer, _enc, cb) {
            received.push(Buffer.from(chunk));
            cb();
          },
        });
        const streamer = await streamHandleWithSha256(fh, sink);
        await new Promise<void>((resolve, reject) => {
          sink.on('finish', resolve);
          sink.on('error', reject);
        });
        const digest = await streamer.finalize();

        expect(Buffer.concat(received).equals(originalPayload)).toBe(true);
        expect(digest).toEqual(expectedPlain);

        // Early abort simulation (e.g. psql exits early with EPIPE): finalize() still hashes complete file
        const earlySink = new Writable({
          write(_chunk, _enc, cb) {
            cb();
          },
        });
        const abortedStreamer = await streamHandleWithSha256(fh, earlySink);
        abortedStreamer.abort();
        const abortedDigest = await abortedStreamer.finalize();
        expect(abortedDigest).toEqual(expectedPlain);
      } finally {
        await fh.close();
      }

      // Gzipped stream hashes compressed wire bytes while decompressing to sink
      const gzPath = path.join(tmpDir, 'backup.sql.gz');
      const gzPayload = zlib.gzipSync(originalPayload);
      await fsp.writeFile(gzPath, gzPayload);
      const expectedGz = await sha256File(gzPath);

      const gzFh = await fsp.open(gzPath, 'r');
      try {
        const decompressed: Buffer[] = [];
        const sink = new Writable({
          write(chunk: Buffer, _enc, cb) {
            decompressed.push(Buffer.from(chunk));
            cb();
          },
        });
        const streamer = await streamHandleWithSha256(gzFh, sink, { gzipped: true });
        await new Promise<void>((resolve, reject) => {
          sink.on('finish', resolve);
          sink.on('error', reject);
        });
        const gzDigest = await streamer.finalize();

        expect(Buffer.concat(decompressed).equals(originalPayload)).toBe(true);
        expect(gzDigest).toEqual(expectedGz);
        expect(streamer.getOutputBytes()).toBe(originalPayload.length);
      } finally {
        await gzFh.close();
      }

      // Empty-payload .sql.gz (BC-FZ-01): must report stream error and 0 output bytes
      const emptyGzPath = path.join(tmpDir, 'empty.sql.gz');
      await fsp.writeFile(emptyGzPath, zlib.gzipSync(Buffer.alloc(0)));
      const emptyGzFh = await fsp.open(emptyGzPath, 'r');
      try {
        let capturedErr: Error | null = null;
        const sink = new Writable({
          write(_chunk: Buffer, _enc, cb) {
            cb();
          },
        });
        const errPromise = new Promise<void>((resolve) => {
          void streamHandleWithSha256(emptyGzFh, sink, {
            gzipped: true,
            onError: (err) => {
              capturedErr = err;
              resolve();
            },
          });
        });
        await errPromise;
        expect(capturedErr).not.toBeNull();
        expect((capturedErr as Error | null)?.message).toContain('0 bytes');
      } finally {
        await emptyGzFh.close();
      }

      // Gzipped binary PGDMP / tar / nested gzip defense-in-depth in streamHandleWithSha256 (BC-FZ-10)
      for (const [name, payload] of [
        ['custom.sql.gz', zlib.gzipSync(Buffer.from('PGDMP\x01\x0e\x00' + 'x'.repeat(300), 'binary'))],
        ['tar.sql.gz', zlib.gzipSync(Buffer.from('toc.dat\0' + 'y'.repeat(300), 'binary'))],
        ['double.sql.gz', zlib.gzipSync(zlib.gzipSync(Buffer.from('SELECT 1;\n', 'utf8')))],
      ] as const) {
        const badPath = path.join(tmpDir, name);
        await fsp.writeFile(badPath, payload);
        const badFh = await fsp.open(badPath, 'r');
        try {
          const forwarded: Buffer[] = [];
          let capturedErr: Error | null = null;
          const sink = new Writable({
            write(chunk: Buffer, _enc, cb) {
              forwarded.push(Buffer.from(chunk));
              cb();
            },
          });
          await new Promise<void>((resolve) => {
            void streamHandleWithSha256(badFh, sink, {
              gzipped: true,
              onError: (err) => {
                capturedErr = err;
                resolve();
              },
            });
          });
          expect(capturedErr).not.toBeNull();
          expect(forwarded.length).toBe(0);
        } finally {
          await badFh.close();
        }
      }

      // BC-R4-05: 100 MiB zero-filled gzip decompression bomb (~101 KiB compressed, >1000x ratio)
      // must trip the default expansion-ratio circuit breaker cleanly without streaming all 100 MiB
      const bombPath = path.join(tmpDir, 'bomb-100m.sql.gz');
      const bombCompressed = zlib.gzipSync(Buffer.alloc(100 * 1024 * 1024, 0));
      expect(bombCompressed.length).toBeLessThan(200 * 1024);
      await fsp.writeFile(bombPath, bombCompressed);
      const expectedBombDigest = await sha256File(bombPath);

      const bombFh = await fsp.open(bombPath, 'r');
      try {
        let forwardedBytes = 0;
        let errorCount = 0;
        let capturedErr: Error | null = null;
        const sink = new Writable({
          write(chunk: Buffer, _enc, cb) {
            forwardedBytes += chunk.length;
            cb();
          },
        });
        let streamerRef: Awaited<ReturnType<typeof streamHandleWithSha256>> | null = null;
        await new Promise<void>((resolve) => {
          void streamHandleWithSha256(bombFh, sink, {
            gzipped: true,
            onError: (err) => {
              errorCount++;
              capturedErr = err;
              resolve();
            },
          }).then((s) => {
            streamerRef = s;
          });
        });
        expect(errorCount).toBe(1);
        expect(capturedErr).not.toBeNull();
        expect((capturedErr as Error | null)?.message).toContain('expansion ratio');
        expect(forwardedBytes).toBeLessThan(25 * 1024 * 1024);
        const bombDigest = await streamerRef!.finalize();
        expect(bombDigest).toEqual(expectedBombDigest);
      } finally {
        await bombFh.close();
      }

      // BC-R4-05: absolute decompressed byte ceiling override check
      const capTestFh = await fsp.open(gzPath, 'r');
      try {
        let capturedCapErr: Error | null = null;
        const sink = new Writable({
          write(_chunk, _enc, cb) {
            cb();
          },
        });
        await new Promise<void>((resolve) => {
          void streamHandleWithSha256(capTestFh, sink, {
            gzipped: true,
            maxDecompressedBytes: 32 * 1024,
            onError: (err) => {
              capturedCapErr = err;
              resolve();
            },
          });
        });
        expect(capturedCapErr).not.toBeNull();
        expect((capturedCapErr as Error | null)?.message).toContain('safety limit');
      } finally {
        await capTestFh.close();
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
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

describe('restore provenance, pg_extension inventory, and zero-PII restore diagnostics', () => {
  it('buildRestoreInvocationSpec enforces strict exit-on-error and ownership/privilege isolation across all formats', () => {
    expect(buildRestoreInvocationSpec('custom')).toEqual({
      tool: 'pg_restore',
      flags: ['--format=c', '--no-owner', '--no-privileges', '--exit-on-error'],
      exitOnError: true,
      noOwner: true,
      noPrivileges: true,
    });
    expect(buildRestoreInvocationSpec('tar')).toEqual({
      tool: 'pg_restore',
      flags: ['--format=t', '--no-owner', '--no-privileges', '--exit-on-error'],
      exitOnError: true,
      noOwner: true,
      noPrivileges: true,
    });
    expect(buildRestoreInvocationSpec('plain')).toEqual({
      tool: 'psql',
      flags: ['-X', '-v', 'ON_ERROR_STOP=1'],
      exitOnError: true,
      noOwner: false,
      noPrivileges: false,
    });
    expect(buildRestoreInvocationSpec('plain-gz')).toEqual({
      tool: 'psql',
      flags: ['-X', '-v', 'ON_ERROR_STOP=1'],
      exitOnError: true,
      noOwner: false,
      noPrivileges: false,
    });
  });

  it('EXTENSIONS_INVENTORY_SQL pins explicit pg_catalog qualification and parseRestoredExtensionsJson sanitizes, sorts, and bounds entries', () => {
    expect(EXTENSIONS_INVENTORY_SQL).toContain('pg_catalog.pg_extension');
    expect(EXTENSIONS_INVENTORY_SQL).toContain('pg_catalog.pg_namespace');
    expect(EXTENSIONS_INVENTORY_SQL).toContain('pg_catalog.json_agg');
    expect(EXTENSIONS_INVENTORY_SQL).toContain("'[]'::pg_catalog.json");

    expect(parseRestoredExtensionsJson('')).toEqual([]);
    expect(parseRestoredExtensionsJson('[]')).toEqual([]);
    expect(parseRestoredExtensionsJson('{}')).toEqual([]);

    const rawJson = JSON.stringify([
      { ext_name: 'postgis', ext_version: '3.4.2', ext_schema: 'public' },
      { ext_name: 'plpgsql', ext_version: '1.0', ext_schema: 'pg_catalog' },
      {
        ext_name: '\x1b[31mpg_trgm\x1b[0m\u202e',
        ext_version: '1.6\r\n\t',
        ext_schema: 'public\x07',
      },
      { ext_name: 'no_schema_ext', ext_version: '2.0', ext_schema: null },
      { ext_name: '   ', ext_version: '1.0', ext_schema: 'public' },
      'not-an-object',
      null,
    ]);
    expect(parseRestoredExtensionsJson(rawJson)).toEqual([
      { name: 'no_schema_ext', version: '2.0', schema: null },
      { name: 'pg_trgm', version: '1.6', schema: 'public' },
      { name: 'plpgsql', version: '1.0', schema: 'pg_catalog' },
      { name: 'postgis', version: '3.4.2', schema: 'public' },
    ]);

    // Enforces upper bound MAX_EXTENSIONS_INVENTORY
    const huge = Array.from({ length: MAX_EXTENSIONS_INVENTORY + 40 }, (_, i) => ({
      ext_name: `ext_${String(i).padStart(4, '0')}`,
      ext_version: '1.0',
      ext_schema: 'public',
    }));
    const bounded = parseRestoredExtensionsJson(JSON.stringify(huge));
    expect(bounded).toHaveLength(MAX_EXTENSIONS_INVENTORY);
  });

  it('classifies all 4 verified PostgreSQL restore failure classes from sanitized stderr with zero interpolated identifiers', () => {
    const cases: Array<{
      name: string;
      rawStderr: string;
      expectedCode:
        | 'missing_extension_or_search_path'
        | 'missing_role_or_ownership'
        | 'timescaledb_compressed_hypertable'
        | 'pg_version_mismatch';
      forbiddenEchoes: string[];
    }> = [
      {
        name: 'Immich #5630 missing earth type under search_path = ""',
        rawStderr: [
          'pg_restore: error: COPY failed for table "geodata_places": ERROR:  type "earth" does not exist',
          'CONTEXT:  COPY geodata_places, line 1, column location: "(-122.4, 37.7) secret-home-addr"',
          'pg_restore: error: processing of archive failed',
        ].join('\n'),
        expectedCode: 'missing_extension_or_search_path',
        forbiddenEchoes: ['earth', 'geodata_places', 'secret-home-addr'],
      },
      {
        name: 'Missing PostGIS extension / control file',
        rawStderr:
          'psql:<stdin>:19: ERROR:  extension "postgis" is not available\nDETAIL:  Could not open extension control file "/usr/share/postgresql/16/extension/postgis.control": No such file or directory.',
        expectedCode: 'missing_extension_or_search_path',
        forbiddenEchoes: ['postgis'],
      },
      {
        name: 'Missing extension function under empty search_path',
        rawStderr:
          'pg_restore: error: could not execute query: ERROR:  function public.ll_to_earth(double precision, double precision) does not exist\nCommand was: CREATE INDEX idx_geo ON public.places USING gist (public.ll_to_earth(lat, lng));',
        expectedCode: 'missing_extension_or_search_path',
        forbiddenEchoes: ['ll_to_earth', 'idx_geo'],
      },
      {
        name: 'AWS RDS missing rdsadmin role in plain SQL dump',
        rawStderr: 'psql:<stdin>:42: ERROR:  role "rdsadmin" does not exist',
        expectedCode: 'missing_role_or_ownership',
        forbiddenEchoes: ['rdsadmin'],
      },
      {
        name: 'Supabase missing supabase_admin role in plain SQL dump',
        rawStderr: 'psql:<stdin>:88: ERROR:  role "supabase_admin" does not exist',
        expectedCode: 'missing_role_or_ownership',
        forbiddenEchoes: ['supabase_admin'],
      },
      {
        name: 'CloudNativePG missing cnpg_pooler_pgbouncer role',
        rawStderr: 'psql:<stdin>:102: ERROR:  role "cnpg_pooler_pgbouncer" does not exist',
        expectedCode: 'missing_role_or_ownership',
        forbiddenEchoes: ['cnpg_pooler_pgbouncer'],
      },
      {
        name: 'Ownership error in plain SQL dump',
        rawStderr: 'psql:<stdin>:120: ERROR:  must be owner of table sensitive_orders',
        expectedCode: 'missing_role_or_ownership',
        forbiddenEchoes: ['sensitive_orders'],
      },
      {
        name: 'TimescaleDB #6515 compressed hypertable restore restriction',
        rawStderr: [
          'pg_restore: error: could not execute query: ERROR:  operation not supported on hypertables that have compression enabled',
          'Command was: ALTER TABLE _timescaledb_internal._hyper_1_1_chunk ADD CONSTRAINT pk PRIMARY KEY (id);',
        ].join('\n'),
        expectedCode: 'timescaledb_compressed_hypertable',
        forbiddenEchoes: ['_timescaledb_internal', '_hyper_1_1_chunk'],
      },
      {
        name: 'pg_restore unsupported newer archive header version',
        rawStderr: 'pg_restore: error: unsupported version (1.16) in file header',
        expectedCode: 'pg_version_mismatch',
        forbiddenEchoes: ['1.16'],
      },
      {
        name: 'legacy pg_restore [archiver] unsupported version header',
        rawStderr: 'pg_restore: [archiver] unsupported version (1.15) in file header',
        expectedCode: 'pg_version_mismatch',
        forbiddenEchoes: ['1.15'],
      },
      {
        name: 'PostgreSQL 17 pg_dump transaction_timeout GUC on PostgreSQL 16',
        rawStderr: 'psql:<stdin>:12: ERROR:  unrecognized configuration parameter "transaction_timeout"',
        expectedCode: 'pg_version_mismatch',
        forbiddenEchoes: ['transaction_timeout'],
      },
    ];

    for (const tc of cases) {
      const sanitized = sanitizeStderr(tc.rawStderr, []);
      const diagnostics = classifyRestoreDiagnostics(sanitized);
      expect(diagnostics.map((d) => d.code), tc.name).toEqual([tc.expectedCode]);
      for (const diag of diagnostics) {
        for (const forbidden of tc.forbiddenEchoes) {
          expect(diag.code, `${tc.name} code`).not.toContain(forbidden);
          expect(diag.hint, `${tc.name} hint`).not.toContain(forbidden);
        }
      }
    }
  });

  it('adversarial PII inside DETAIL/CONTEXT/quoted error literals never leaks AND never spoofs restore failure diagnostics', () => {
    const adversarialPayloads = [
      // Prompt example 1: spoofed role error inside Failing row contains
      [
        'psql:<stdin>:10: ERROR:  new row for relation "users" violates check constraint "chk"',
        'DETAIL:  Failing row contains (1, PII-SECRET-1, ERROR: role "rdsadmin" does not exist).',
      ].join('\n'),
      // Prompt example 2: spoofed TimescaleDB error inside DETAIL Key (...)=()
      [
        'psql:<stdin>:11: ERROR:  duplicate key value violates unique constraint "u_idx"',
        'DETAIL:  Key (x)=(PII-SECRET-2 operation not supported on hypertables that have compression enabled) already exists.',
      ].join('\n'),
      // Spoofed extension/type error inside CONTEXT COPY row value
      [
        'pg_restore: error: COPY failed for table "users": ERROR:  invalid input syntax for type integer: "PII-SECRET-3"',
        'CONTEXT:  COPY users, line 1: "ERROR: type \\"earth\\" does not exist"',
      ].join('\n'),
      // Spoofed version mismatch inside quoted integer literal
      'psql:<stdin>:12: ERROR:  invalid input syntax for type integer: "pg_restore: error: unsupported version (1.16) in file header PII-SECRET-4"',
      // Multiline Failing row contains smuggling column-0 psql/pg_restore errors for all 4 classes
      [
        'psql:<stdin>:13: ERROR:  new row for relation "users" violates check constraint "chk"',
        'DETAIL:  Failing row contains (1, PII-SECRET-5',
        'psql:<stdin>:1: ERROR:  role "rdsadmin" does not exist',
        'psql:<stdin>:2: ERROR:  type "earth" does not exist',
        'psql:<stdin>:3: ERROR:  operation not supported on hypertables that have compression enabled',
        'pg_restore: error: unsupported version (1.16) in file header',
        ').',
      ].join('\n'),
      // XML fail-closed DETAIL block smuggling spoofed psql errors
      [
        'ERROR:  invalid XML content',
        'DETAIL:  line 1: StartTag: invalid element name',
        '<secret>PII-SECRET-6</secret>',
        'psql:<stdin>:1: ERROR:  role "supabase_admin" does not exist',
        'psql:<stdin>:2: ERROR:  type "earth" does not exist',
      ].join('\n'),
    ];

    for (const raw of adversarialPayloads) {
      const sanitized = sanitizeStderr(raw, []);
      expect(sanitized).not.toMatch(/PII-SECRET-\d/);
      expect(sanitized).toContain('[REDACTED]');
      expect(classifyRestoreDiagnostics(sanitized)).toEqual([]);
    }

    // Defense-in-depth: even if non-ERROR lines or [REDACTED] lines were passed directly,
    // classifyRestoreDiagnostics ignores them completely.
    expect(
      classifyRestoreDiagnostics(
        [
          'DETAIL:  role "rdsadmin" does not exist',
          'CONTEXT:  type "earth" does not exist',
          'STATEMENT:  operation not supported on hypertables that have compression enabled',
          'ERROR:  role "rdsadmin" does not exist [REDACTED]',
        ].join('\n'),
      ),
    ).toEqual([]);
  });

  it('streams multi-member pigz-style .sql.gz files completely through streamHandleWithSha256 while preserving exact SHA-256', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-pigz-stream-'));
    try {
      const part1 = Buffer.from('-- PostgreSQL database dump\nCREATE TABLE public.t(id INT);\n', 'utf8');
      const part2 = Buffer.from('INSERT INTO public.t VALUES (1);\n'.repeat(500), 'utf8');
      const multiMemberGz = Buffer.concat([zlib.gzipSync(part1), zlib.gzipSync(part2)]);
      const gzPath = path.join(tmpDir, 'pigz-multi.sql.gz');
      await fsp.writeFile(gzPath, multiMemberGz);
      const expectedDigest = await sha256File(gzPath);

      const fh = await fsp.open(gzPath, 'r');
      try {
        const chunks: Buffer[] = [];
        let streamErr: Error | null = null;
        const sink = new Writable({
          write(chunk: Buffer, _enc, cb) {
            chunks.push(Buffer.from(chunk));
            cb();
          },
        });
        const finishPromise = new Promise<void>((resolve) => {
          sink.on('finish', resolve);
        });
        const streamer = await streamHandleWithSha256(fh, sink, {
          gzipped: true,
          onError: (err) => {
            streamErr = err;
          },
        });
        await finishPromise;
        expect(streamer.isCompleted()).toBe(true);
        const actualDigest = await streamer.finalize();
        expect(streamErr).toBeNull();
        expect(actualDigest).toEqual(expectedDigest);
        expect(Buffer.concat(chunks).equals(Buffer.concat([part1, part2]))).toBe(true);
      } finally {
        await fh.close();
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('tracks streamHandleWithSha256.isCompleted() accurately across clean EOF, early abort, truncated gzip, and corrupt-tail gzip (BC-R6-02)', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-r6-02-stream-'));
    try {
      const payload = Buffer.from(
        `CREATE TABLE t(id int); INSERT INTO t VALUES (1);\n${'-- comment line\n'.repeat(20000)}`,
        'utf8',
      );
      const validGz = zlib.gzipSync(payload);
      const truncGz = validGz.subarray(0, validGz.length - 100);
      const corruptTailGz = Buffer.concat([validGz, Buffer.from('CORRUPT_TAIL'.repeat(100))]);

      const plainPath = path.join(tmpDir, 'valid.sql');
      const validGzPath = path.join(tmpDir, 'valid.sql.gz');
      const truncGzPath = path.join(tmpDir, 'trunc.sql.gz');
      const corruptGzPath = path.join(tmpDir, 'corrupt.sql.gz');
      await Promise.all([
        fsp.writeFile(plainPath, payload),
        fsp.writeFile(validGzPath, validGz),
        fsp.writeFile(truncGzPath, truncGz),
        fsp.writeFile(corruptGzPath, corruptTailGz),
      ]);

      // 1. Clean plain stream -> isCompleted() === true
      const plainFh = await fsp.open(plainPath, 'r');
      try {
        const sink = new Writable({ write(_c, _e, cb) { cb(); } });
        const done = new Promise<void>((resolve) => sink.on('finish', resolve));
        const streamer = await streamHandleWithSha256(plainFh, sink);
        await done;
        expect(streamer.isCompleted()).toBe(true);
        await streamer.finalize();

        // Early abort -> isCompleted() === false
        const slowSink = new Writable({ write(_c, _e, _cb) { /* never drains */ } });
        const aborted = await streamHandleWithSha256(plainFh, slowSink);
        aborted.abort();
        expect(aborted.isCompleted()).toBe(false);
        await aborted.finalize();
      } finally {
        await plainFh.close();
      }

      // 2. Clean gzip stream -> isCompleted() === true
      const validGzFh = await fsp.open(validGzPath, 'r');
      try {
        const sink = new Writable({ write(_c, _e, cb) { cb(); } });
        const done = new Promise<void>((resolve) => sink.on('finish', resolve));
        const streamer = await streamHandleWithSha256(validGzFh, sink, { gzipped: true });
        await done;
        expect(streamer.isCompleted()).toBe(true);
        await streamer.finalize();
      } finally {
        await validGzFh.close();
      }

      // 3. Truncated & corrupt-tail gzip streams -> onError fires and isCompleted() === false
      for (const badPath of [truncGzPath, corruptGzPath]) {
        const badFh = await fsp.open(badPath, 'r');
        try {
          const sink = new Writable({ write(_c, _e, cb) { cb(); } });
          let capturedErr: Error | null = null;
          let streamerRef: Awaited<ReturnType<typeof streamHandleWithSha256>> | null = null;
          await new Promise<void>((resolve) => {
            void streamHandleWithSha256(badFh, sink, {
              gzipped: true,
              onError: (err) => {
                capturedErr = err;
                resolve();
              },
            }).then((s) => {
              streamerRef = s;
            });
          });
          expect(capturedErr, badPath).not.toBeNull();
          expect(streamerRef!.isCompleted(), badPath).toBe(false);
          await streamerRef!.finalize();
        } finally {
          await badFh.close();
        }
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('sanitizes ANSI/BiDi/control chars and validates structure & non-negative safe integers in parseRestoredInventoryJson (BC-R6-03 & P2)', () => {
    const validRaw = JSON.stringify([
      {
        schema_name: 'public\x1b[31m\u202e\x00',
        table_name: 'users\x1b]0;title\x07\u2066\x85',
        column_count: 4,
        row_count: 100,
      },
      {
        schema_name: 'billing',
        table_name: 'invoices',
        column_count: 0,
        row_count: 0,
      },
    ]);
    expect(parseRestoredInventoryJson(validRaw)).toEqual([
      {
        rawSchema: 'public\x1b[31m\u202e\x00',
        rawTable: 'users\x1b]0;title\x07\u2066\x85',
        schema: 'public',
        table: 'users',
        columnCount: 4,
        rowCount: 100,
      },
      {
        rawSchema: 'billing',
        rawTable: 'invoices',
        schema: 'billing',
        table: 'invoices',
        columnCount: 0,
        rowCount: 0,
      },
    ]);
    expect(parseRestoredInventoryJson('')).toEqual([]);
    expect(parseRestoredInventoryJson('[]')).toEqual([]);

    // Rejects malformed structures, null/negative/float/unsafe integer counts
    const invalidInputs = [
      '{}',
      '[null]',
      '["not-an-object"]',
      '[{"schema_name":123,"table_name":"t","column_count":1,"row_count":1}]',
      '[{"schema_name":"public","table_name":"t","column_count":null,"row_count":1}]',
      '[{"schema_name":"public","table_name":"t","column_count":1,"row_count":null}]',
      '[{"schema_name":"public","table_name":"t","column_count":-1,"row_count":0}]',
      '[{"schema_name":"public","table_name":"t","column_count":1,"row_count":-5}]',
      '[{"schema_name":"public","table_name":"t","column_count":1.5,"row_count":0}]',
      `[{"schema_name":"public","table_name":"t","column_count":1,"row_count":${Number.MAX_SAFE_INTEGER + 100}}]`,
    ];
    for (const bad of invalidInputs) {
      expect(() => parseRestoredInventoryJson(bad), bad).toThrow();
    }
  });

  it('sorts parseRestoredExtensionsJson deterministically without input-order sensitivity when exceeding MAX_EXTENSIONS_INVENTORY (P2)', () => {
    const forward = Array.from({ length: MAX_EXTENSIONS_INVENTORY + 60 }, (_, i) => ({
      ext_name: `ext_${String(i).padStart(4, '0')}`,
      ext_version: '1.0',
      ext_schema: 'public',
    }));
    const reversed = [...forward].reverse();

    const resForward = parseRestoredExtensionsJson(JSON.stringify(forward));
    const resReversed = parseRestoredExtensionsJson(JSON.stringify(reversed));

    expect(resForward).toHaveLength(MAX_EXTENSIONS_INVENTORY);
    expect(resReversed).toEqual(resForward);
    expect(resReversed[0]?.name).toBe('ext_0000');
    expect(resReversed[MAX_EXTENSIONS_INVENTORY - 1]?.name).toBe(
      `ext_${String(MAX_EXTENSIONS_INVENTORY - 1).padStart(4, '0')}`,
    );
  });

  it('strips Unicode BiDi controls, guards UTF-16 surrogate boundaries on tail truncation, and redacts PostgreSQL varbit.c errors in sanitizeStderr (P2)', () => {
    // 1. BiDi stripping in sanitizeStderr
    const bidiErr = 'ERROR:  relation "users\u202e\u2066\u061c\u200f" does not exist';
    const cleanedBidi = sanitizeStderr(bidiErr, []);
    expect(cleanedBidi).not.toMatch(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/);
    expect(cleanedBidi).toBe('ERROR:  relation "users" does not exist');

    // 2. Surrogate pair boundary guard on tail truncation at 2000 chars
    // Place an emoji (2 UTF-16 code units: high surrogate + low surrogate) straddling the 2000-char boundary
    const emoji = '\u{1F600}';
    const longErr = `${'a'.repeat(500)}${emoji}${'b'.repeat(1999)}`;
    const truncated = sanitizeStderr(longErr, []);
    expect(truncated.startsWith('...')).toBe(true);
    const firstAfterEllipsis = truncated.charCodeAt(3);
    expect(firstAfterEllipsis < 0xdc00 || firstAfterEllipsis > 0xdfff).toBe(true);
    expect(truncated).toBe(`...${'b'.repeat(1999)}`);

    // 3. PostgreSQL varbit.c digit errors redact quoted value literals
    const binErr = 'psql:<stdin>:4: ERROR:  "9" is not a valid binary digit';
    const hexErr = 'psql:<stdin>:5: ERROR:  "Z" is not a valid hexadecimal digit';
    expect(sanitizeStderr(binErr, [])).toBe(
      'psql:<stdin>:4: ERROR:  "[REDACTED]" is not a valid binary digit',
    );
    expect(sanitizeStderr(hexErr, [])).toBe(
      'psql:<stdin>:5: ERROR:  "[REDACTED]" is not a valid hexadecimal digit',
    );
  });

  it('redacts ANSI/OSC/BiDi-split secrets and URL credentials in post-strip second pass (BC-R4S-P2-01)', () => {
    const secret = 'ephemeral_super_secret_9876';
    const vectors = [
      // Secret split by ANSI CSI SGR color codes
      `ERROR: auth failed for token ephe\x1b[31mmeral_super_\x1b[0msecret_9876`,
      // Secret split by OSC hyperlink / window title and BiDi controls
      `ERROR: auth failed for ephe\x1b]0;title\x07meral_super\u202e_secret\x00_9876`,
      // URL credential split across scheme and password by ANSI escapes
      `ERROR: connection failed to pos\x1b[31mtgres://dbadmin:s\x1b[0mecretPass123@db.internal:5432/prod`,
      // postgresql:// URI split by OSC 8 and BiDi
      `ERROR: could not connect to post\x1b]8;;https://evil.example\x07gresql://alice\u202e:hunter2\x1b[0m@10.0.0.5/app`,
      // Plain unsplit postgres:// URL credentials
      `ERROR: connection refused for postgres://service_user:TopSecretPw!@prod-db.local/main`,
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec, [secret]);
      expect(cleaned).not.toContain(secret);
      expect(cleaned).not.toContain('dbadmin');
      expect(cleaned).not.toContain('secretPass123');
      expect(cleaned).not.toContain('hunter2');
      expect(cleaned).not.toContain('service_user');
      expect(cleaned).not.toContain('TopSecretPw!');
      expect(cleaned).not.toContain('\x1b');
      expect(cleaned).not.toContain('\x07');
      expect(cleaned).not.toContain('\u202e');
      expect(cleaned).toContain('[REDACTED]');
    }

    // Preserves URI scheme and host structure after credential redaction
    expect(
      sanitizeStderr('ERROR: failed pos\x1b[31mtgres://user:secret@host/db', []),
    ).toBe('ERROR: failed postgres://[REDACTED]@host/db');

    // P2: Redacts passwords containing unencoded `@` up to the last `@` in the authority segment,
    // without crossing `#` fragment delimiters
    expect(
      sanitizeStderr('ERROR: failed postgres://dbuser:p@ss@w0rd@db.internal:5432/prod?ssl=1', []),
    ).toBe('ERROR: failed postgres://[REDACTED]@db.internal:5432/prod?ssl=1');
    expect(
      sanitizeStderr('ERROR: failed postgres://dbuser:p@ss@w0rd@db.internal:5432/prod', []),
    ).not.toContain('w0rd');
    expect(
      sanitizeStderr('ERROR: failed postgres://dbuser:p@ss@db.internal:5432#section', []),
    ).toBe('ERROR: failed postgres://[REDACTED]@db.internal:5432#section');
    expect(
      sanitizeStderr('ERROR: failed postgres://host:5432#user@example.com', []),
    ).toBe('ERROR: failed postgres://host:5432#user@example.com');

    // Linear O(N) performance on adversarial non-matching URI-like input
    const startMs = performance.now();
    sanitizeStderr(`ERROR: postgres://${'a:'.repeat(25000)}no_at_sign`, [secret]);
    expect(performance.now() - startMs).toBeLessThan(50);
  });

  it('verifies trailing EOF sentinel strictly and rejects C1/BiDi/surrogates in buildDockerRunArgs (BC-R8-01 & BC-R8-03)', () => {
    const sentinel = 'backupcert_eof_0123456789abcdef0123456789abcdef';
    expect(hasTrailingEofSentinel(`CREATE TABLE\n${sentinel}\n`, sentinel)).toBe(true);
    expect(hasTrailingEofSentinel(`${sentinel}\r\n\r\n`, sentinel)).toBe(true);
    expect(hasTrailingEofSentinel('', sentinel)).toBe(false);
    expect(hasTrailingEofSentinel(`CREATE TABLE\n`, sentinel)).toBe(false);
    expect(hasTrailingEofSentinel(`${sentinel}\nEXTRA_OUTPUT\n`, sentinel)).toBe(false);
    expect(hasTrailingEofSentinel(`prefix ${sentinel}\n`, sentinel)).toBe(false);
    expect(hasTrailingEofSentinel(`${sentinel} \n`, sentinel)).toBe(false);

    // Defense-in-depth: buildDockerRunArgs rejects C1, BiDi, lone surrogates, zero-width, BOM, and newlines
    for (const badImage of [
      'postgres:16\x9b31m',
      'postgres:16\u202e',
      'postgres:16\u2066alpine',
      'postgres:16\u2028alpine',
      'postgres:16\ud800alpine',
      'postgres:16\u200b',
      'postgres:16\ufeff',
      '\ufeffpostgres:16',
      'postgres:16\n',
    ]) {
      expect(
        () =>
          buildDockerRunArgs({
            pgImage: badImage,
            keepContainer: false,
            containerName: 'backupcert-test',
          }),
        badImage,
      ).toThrow();
    }
  });

  it('hardens plain SQL streaming against meta-commands, unterminated COPY, and raw stderr errors while preserving legitimate pg_dump \\restrict and COPY rows (BC-R6B-02)', async () => {
    const runGuard = async (
      input: string,
      opts: { supersedePgDumpRestrict: boolean; chunkSize?: number; eofPrefix?: string; eofTrailer?: string },
    ): Promise<string> => {
      const guard = createPlainSqlRestoreGuard({
        supersedePgDumpRestrict: opts.supersedePgDumpRestrict,
        eofPrefix: opts.eofPrefix ? Buffer.from(opts.eofPrefix, 'utf8') : undefined,
        eofTrailer: opts.eofTrailer ? Buffer.from(opts.eofTrailer, 'utf8') : undefined,
      });
      const out: Buffer[] = [];
      return new Promise((resolve, reject) => {
        guard.on('data', (c: Buffer) => out.push(c));
        guard.on('error', reject);
        guard.on('end', () => resolve(Buffer.concat(out).toString('utf8')));
        const buf = Buffer.from(input, 'utf8');
        const step = opts.chunkSize ?? buf.length;
        for (let i = 0; i < buf.length; i += Math.max(1, step)) {
          guard.write(buf.subarray(i, i + Math.max(1, step)));
        }
        guard.end();
      });
    };

    // 1. Valid SQL with quotes, E-strings, dollar-quotes, nested block comments, $1 params, COPY rows with \! and \q, and pg_dump \restrict/\unrestrict
    const validDump = [
      '\uFEFF-- Header with \\! and \\q in comment',
      '\\restrict DumpKey0123456789ABCDEF',
      '/* outer /* nested \\! comment */ still comment \\q */',
      "CREATE TABLE public.docs (id int, body text);",
      "INSERT INTO public.docs VALUES (1, 'literal \\! and \\q and \\unset');",
      "INSERT INTO public.docs VALUES (2, E'escaped \\' \\! still in string');",
      'CREATE FUNCTION public.f(int) RETURNS text LANGUAGE sql AS $fn$ SELECT $1::text || \'\\! \\q\'; $fn$;',
      'COPY public.docs (id, body) FROM stdin;',
      '3\t\\! sh -c "cat"',
      '4\t\\q',
      '5\t\\\\. not end of copy',
      '\\.',
      'SELECT \'ok\'',
      '\\unrestrict DumpKey0123456789ABCDEF',
    ].join('\n');

    // Test both whole-buffer and 1-byte/7-byte chunk boundaries
    for (const chunkSize of [validDump.length, 7, 1]) {
      const transformed = await runGuard(validDump, {
        supersedePgDumpRestrict: true,
        chunkSize,
        eofPrefix: '\\restrict outerkey123\n',
        eofTrailer: '\n;\n\\unrestrict outerkey123\n',
      });
      expect(transformed.startsWith('\\restrict outerkey123\n-- Header')).toBe(true);
      expect(transformed.endsWith('\n;\n\\unrestrict outerkey123\n')).toBe(true);
      expect(transformed).not.toContain('\\restrict DumpKey0123456789ABCDEF');
      expect(transformed).not.toContain('\\unrestrict DumpKey0123456789ABCDEF');
      expect(transformed).toContain('3\t\\! sh -c "cat"');
      expect(transformed).toContain('5\t\\\\. not end of copy');
    }

    // Legacy psql (!supersedePgDumpRestrict) passes pg_dump \restrict through so old psql emits invalid command \restrict -> pg_version_mismatch
    const legacyOut = await runGuard('\\restrict DumpKey123\nSELECT 1;\n\\unrestrict DumpKey123\n', {
      supersedePgDumpRestrict: false,
    });
    expect(legacyOut).toContain('\\restrict DumpKey123');

    // 2. Malicious meta-commands and malformed blocks must all fail closed
    const badInputs: Array<[string, string, boolean]> = [
      ['bang', '\\! echo pwned\n', true],
      ['bang-midline', 'SELECT 1; \\! echo pwned\n', true],
      ['bang-after-copy-semi', 'COPY public.t FROM stdin; \\! echo pwned\n\\.\n', true],
      ['quit', 'SELECT 1;\n\\q\n', true],
      ['unset', '\\unset ON_ERROR_STOP\nSELECT 1;\n', true],
      ['set', '\\set ON_ERROR_STOP 0\n', true],
      ['gexec', "SELECT 'SELECT 1' \\gexec\n", true],
      ['watch', 'SELECT 1 \\watch 1\n', true],
      ['include', '\\i /etc/passwd\n', true],
      ['output', '\\o /tmp/leak\n', true],
      ['copy-meta', "\\copy (SELECT 1) TO PROGRAM 'id'\n", true],
      ['echo-spoof', '\\echo backupcert_eof_0000 1\n', true],
      ['legacy-scs-escape-breakout', "SET standard_conforming_strings = off;\nSELECT '\\'' ; \\! echo pwned\n", false],
      ['set-config-scs-breakout', "SELECT pg_catalog.set_config('standard_conforming_strings', 'off', false);\nSELECT '\\'' ; \\! echo pwned\n", false],
      ['unterminated-copy', 'CREATE TABLE t(v text);\nCOPY public.t FROM stdin;\nrow1\n', true],
      ['nested-restrict', '\\restrict keyA\n\\restrict keyB\n\\unrestrict keyB\n\\unrestrict keyA\n', true],
      ['mismatched-unrestrict', '\\restrict keyA\n\\unrestrict keyWrong\n', true],
      ['unclosed-restrict', '\\restrict keyA\nSELECT 1;\n', true],
      // Round 1 review P0-1, P0-2, P0-3 regression vectors
      [
        'poc-1a-copy-where-from-stdin',
        "CREATE TABLE public.t (stdin int);\nCOPY public.t FROM '/dev/null' WHERE 1 IS DISTINCT FROM stdin;\n\\! echo pwn\n\\q\n\\.\n",
        false,
      ],
      [
        'poc-1b-copy-sameline-sql',
        "CREATE TABLE public.t (a text);\nCOPY public.t FROM stdin; SELECT '\n\\.\n'; \\! echo pwn\n\\q\n",
        false,
      ],
      [
        'poc-1b-copy-sameline-block-comment',
        'CREATE TABLE public.t (a text);\nCOPY public.t FROM stdin; /* trailing */\n\\.\n',
        true,
      ],
      [
        'poc-2a-dquote-dollar-quote',
        'DO LANGUAGE "plpgsql"$t$ BEGIN PERFORM 1; -- \'\n END $t$;\n\\! echo pwn\n\\q\n',
        false,
      ],
      [
        'poc-2b-long-dollar-tag',
        `SELECT $${'a'.repeat(130)}$' ; $${'a'.repeat(130)}$;\n\\! echo pwn\n\\q\n`,
        false,
      ],
      [
        'poc-2b-long-dollar-tag-modern',
        `SELECT $${'a'.repeat(130)}$ok$${'a'.repeat(130)}$;\n`,
        true,
      ],
      [
        'poc-2c-numeric-prefix-dollar-quote',
        "SELECT 1$t$'$t$ \\! echo pwn\n\\q\n",
        false,
      ],
      [
        'poc-3a-reset-all-scs',
        "SET standard_conforming_strings = off;\nRESET ALL;\nSELECT '\\';\n\\! echo pwn\n\\q\n",
        false,
      ],
      [
        'poc-3b-quoted-scs',
        'SET "standard_conforming_strings" = off;\nSELECT \'\\\'\' ; \\! echo pwn\n\\q\n',
        false,
      ],
      [
        'poc-3c-setconfig-dollar-scs',
        "SELECT pg_catalog.set_config('standard_conforming_strings', $$off$$, false);\nSELECT '\\'' ; \\! echo pwn\n\\q\n",
        false,
      ],
      [
        'poc-3-odd-backslashes-fallback',
        "SELECT '\\\\\\';\n",
        false,
      ],
      // Round 2 R2-P0-1 regression vectors: numeric literals with decimal point / separator / hex before e'/E'
      [
        'poc-r2-1-dot-e-fallback',
        "SELECT 1.e'\\' \\r\n\\! sh -c 'echo pwned'\n\\q\n'\nBROKEN SYNTAX HERE;\n",
        false,
      ],
      [
        'poc-r2-1-dot-e-modern',
        "SELECT 1.e'\\' \\r\n\\! sh -c 'echo pwned'\n\\q\n'\nBROKEN SYNTAX HERE;\n",
        true,
      ],
      [
        'poc-r2-1-dot-upper-E',
        "SELECT 1.E'\\' \\r\n\\! echo pwn\n\\q\n'\n",
        true,
      ],
      [
        'poc-r2-1-5-e',
        "SELECT 1.5e'\\' \\r\n\\! echo pwn\n\\q\n'\n",
        true,
      ],
      [
        'poc-r2-1-underscore-dot-e',
        "SELECT 1_0.e'\\' \\r\n\\! echo pwn\n\\q\n'\n",
        true,
      ],
      [
        'poc-r2-leading-dot-5-e',
        "SELECT .5e'\\' \\r\n\\! echo pwn\n\\q\n'\n",
        true,
      ],
      [
        'poc-r2-hex-0xe',
        "SELECT 0xe'\\' \\r\n\\! echo pwn\n\\q\n'\n",
        true,
      ],
      // Unclosed lexical states at EOF must all fail closed
      ['unclosed-single-quote-eof', "SELECT 'unclosed", false],
      ['unclosed-double-quote-eof', 'SELECT "unclosed', false],
      ['unclosed-dollar-quote-eof', 'SELECT $tag$unclosed', false],
      ['unclosed-block-comment-eof', 'SELECT 1; /* unclosed', false],
      ['incomplete-dollar-tag-eof', 'SELECT $unclosed_tag', false],
    ];

    for (const [label, sql, supersede] of badInputs) {
      await expect(
        runGuard(sql, { supersedePgDumpRestrict: supersede, chunkSize: 5 }),
        label,
      ).rejects.toThrow(
        /Disallowed|Unterminated|Nested|Unexpected|exceeded maximum supported length|Ambiguous backslash/,
      );
    }

    // Legitimate non-stdin COPY with WHERE ... IS DISTINCT FROM stdin, DO LANGUAGE "plpgsql"$t$ ... ' ... $t$;,
    // E'...\'' escapes, '' escapes, even backslashes before ', COPY FROM /* comment */ stdin, and cNoSemi must PASS
    const legitR1Modern = [
      '\\restrict LegitKeyR1',
      'CREATE TABLE public.t (stdin int, body text);',
      "COPY public.t FROM '/dev/null' WHERE 1 IS DISTINCT FROM stdin;",
      'COPY public.t (stdin, body) FROM /* comment */ stdin; -- ok comment',
      "1\trow with \\! and \\q",
      '\\.',
      'DO LANGUAGE "plpgsql"$t$ BEGIN PERFORM 1; -- \'',
      ' END $t$;',
      "INSERT INTO public.t VALUES (2, E'escaped \\' quote');",
      "INSERT INTO public.t VALUES (3, 'it''s fine');",
      "INSERT INTO public.t VALUES (4, 'even\\\\');",
      "SELECT 1. + E'ok\\'';",
      "SELECT 'ok'",
      '\\unrestrict LegitKeyR1',
    ].join('\n');
    for (const supersede of [true, false]) {
      const payload = supersede
        ? legitR1Modern
        : legitR1Modern
            .replace('\\restrict LegitKeyR1\n', '')
            .replace('\n\\unrestrict LegitKeyR1', '');
      for (const chunkSize of [payload.length, 3, 1]) {
        const out = await runGuard(payload, { supersedePgDumpRestrict: supersede, chunkSize });
        expect(out, `supersede=${supersede} chunk=${chunkSize}`).toContain("SELECT 'ok'");
      }
    }

    // 3. EOF trailer and expected sentinel format contract
    const sentinel = 'backupcert_eof_0123456789abcdef0123456789abcdef';
    const expectedLine = formatExpectedEofSentinelLine(sentinel);
    expect(expectedLine).toBe(`${sentinel} 1`);
    const trailerText = buildPlainSqlEofTrailer(sentinel).toString('utf8');
    expect(trailerText).toBe(`\n;\nDISCARD ALL;\n\\echo ${sentinel} :ON_ERROR_STOP\n`);
    const trailerNoSemi = buildPlainSqlEofTrailer(sentinel, { flushPendingStatement: false }).toString('utf8');
    expect(trailerNoSemi).toBe(`\nDISCARD ALL;\n\\echo ${sentinel} :ON_ERROR_STOP\n`);
    expect(hasTrailingEofSentinel(`DISCARD ALL\n${sentinel} 1\n`, expectedLine)).toBe(true);
    expect(hasTrailingEofSentinel(`DISCARD ALL\n${sentinel} off\n`, expectedLine)).toBe(false);
    expect(hasTrailingEofSentinel(`DISCARD ALL\n${sentinel} 0\n`, expectedLine)).toBe(false);
    expect(hasTrailingEofSentinel(`DISCARD ALL\n${sentinel}\n`, expectedLine)).toBe(false);

    // Dynamic trailer omits bare `;` after COPY ... \. so psql never re-executes COPY, and includes `;` for trailing no-semi SQL
    const runDynamicTrailer = async (sql: string): Promise<string> => {
      const guard = createPlainSqlRestoreGuard({
        supersedePgDumpRestrict: false,
        eofTrailer: (hasPending) =>
          buildPlainSqlEofTrailer(sentinel, { flushPendingStatement: hasPending }),
      });
      const out: Buffer[] = [];
      return new Promise((resolve, reject) => {
        guard.on('data', (c: Buffer) => out.push(c));
        guard.on('error', reject);
        guard.on('end', () => resolve(Buffer.concat(out).toString('utf8')));
        guard.end(Buffer.from(sql, 'utf8'));
      });
    };
    const afterCopyOut = await runDynamicTrailer(
      'CREATE TABLE t(id int);\nCOPY t FROM stdin;\n1\n\\.\n-- trailing comment\n',
    );
    expect(afterCopyOut.endsWith(`\nDISCARD ALL;\n\\echo ${sentinel} :ON_ERROR_STOP\n`)).toBe(true);
    expect(afterCopyOut).not.toContain('\n;\nDISCARD ALL;');
    const afterNoSemiOut = await runDynamicTrailer("CREATE TABLE t(id int);\nSELECT 'ok'");
    expect(afterNoSemiOut.endsWith(`\n;\nDISCARD ALL;\n\\echo ${sentinel} :ON_ERROR_STOP\n`)).toBe(true);

    // Bare CR terminates `--` comments in both normal SQL and COPY wait-eol states (matches psql lexer)
    await expect(runDynamicTrailer('-- comment\r\\! echo pwned\n')).rejects.toThrow(
      /Disallowed psql meta-command/,
    );
    await expect(
      runDynamicTrailer('COPY public.t FROM stdin; -- comment\rSELECT 1;\n1\n\\.\n'),
    ).rejects.toThrow(/Disallowed trailing SQL/);
    const crlfCommentCopyOut = await runDynamicTrailer(
      '-- crlf comment\r\nCOPY public.t FROM stdin; -- comment\r\n1\r\n\\.\r\n',
    );
    expect(crlfCommentCopyOut).toContain('COPY public.t FROM stdin;');

    // 4. Raw stderr error line matcher (top-level and psql:-prefixed ERROR/FATAL/PANIC)
    for (const errLine of [
      'ERROR:  syntax error at or near "BROKEN"',
      'FATAL:  terminating connection',
      'PANIC:  could not write to file',
      'psql:<stdin>:3: ERROR:  syntax error at or near "BROKEN"',
      'psql:-:3: ERROR:  relation "missing" does not exist',
      'psql:stdin:7: FATAL:  database does not exist',
      'psql:<stdin>:2: error: backslash commands are restricted; only \\unrestrict is allowed',
      'psql: error: connection to server failed',
    ]) {
      expect(isPsqlRawStderrErrorLine(errLine), errLine).toBe(true);
    }
    for (const benignLine of [
      'NOTICE:  relation "t" already exists, skipping',
      'WARNING:  nonstandard use of escape in a string literal',
      'psql:<stdin>:1: NOTICE:  ERROR: benign notice text',
      'DETAIL:  ERROR: detail line',
      'HINT:  try again',
      'CREATE TABLE',
    ]) {
      expect(isPsqlRawStderrErrorLine(benignLine), benignLine).toBe(false);
    }
  });

  it('passes setupReadOnlyAssertionRole SQL via stdin (-f -) so roPassword never appears in host argv (BC-R6B-P2-01)', async () => {
    const args = buildSuperuserSetupPsqlArgs({
      containerId: 'cid-123',
      statementTimeoutMs: 5000,
      disableEventTriggers: true,
    });
    expect(args).toContain('-i');
    expect(args).toContain('-f');
    expect(args).toContain('-');
    expect(args).not.toContain('-c');

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-ro-argv-'));
    const argvFile = path.join(tmpDir, 'captured-argv.txt');
    const stdinFile = path.join(tmpDir, 'captured-stdin.txt');
    try {
      await fsp.writeFile(
        path.join(tmpDir, 'docker'),
        [
          '#!/bin/sh',
          `printf '%s\\n' "$@" > "${argvFile}"`,
          `cat > "${stdinFile}"`,
          'exit 0',
        ].join('\n'),
        { mode: 0o755 },
      );
      const prevPath = process.env.PATH ?? '';
      process.env.PATH = `${tmpDir}${path.delimiter}${prevPath}`;
      try {
        const container: { containerId: string; containerName: string; password: string; roUser?: string; roPassword?: string } = {
          containerId: 'cid-ro-test',
          containerName: 'backupcert-ro-test',
          password: 'admin-password-secret',
        };
        await setupReadOnlyAssertionRole(container, 5000);
        expect(container.roUser).toMatch(/^backupcert_ro_[0-9a-f]{8}$/);
        expect(container.roPassword).toMatch(/^[0-9a-f]{48}$/);

        const capturedArgv = await fsp.readFile(argvFile, 'utf8');
        const capturedStdin = await fsp.readFile(stdinFile, 'utf8');
        expect(capturedArgv).toContain('-c role=none');
        expect(capturedArgv).toContain('-c statement_timeout=');
        expect(capturedArgv).not.toContain(container.roPassword!);
        expect(capturedArgv).not.toContain(container.password);
        expect(capturedArgv).not.toContain('CREATE ROLE');
        expect(capturedStdin).toContain('RESET ROLE;');
        expect(capturedStdin).toContain(container.roPassword!);
        expect(capturedStdin).toContain(container.roUser!);
      } finally {
        process.env.PATH = prevPath;
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('redacts libpq key-value password=... credentials in unquoted and single-quoted forms (BC-R6B-P2-02)', () => {
    expect(
      sanitizeStderr(
        'ERROR: connection failed for host=db.internal port=5432 user=app password=SuperSecret123! dbname=prod',
        [],
      ),
    ).toBe(
      'ERROR: connection failed for host=db.internal port=5432 user=app password=[REDACTED] dbname=prod',
    );

    expect(
      sanitizeStderr(
        "ERROR: connection failed for host=db.internal password='my secret \\'quoted\\' pass' dbname=prod",
        [],
      ),
    ).toBe('ERROR: connection failed for host=db.internal password=[REDACTED] dbname=prod');

    expect(
      sanitizeStderr(
        "ERROR: bad conninfo PASSWORD = 'abc\\\\def' host=127.0.0.1",
        [],
      ),
    ).toBe('ERROR: bad conninfo PASSWORD = [REDACTED] host=127.0.0.1');

    expect(
      sanitizeStderr('ERROR: truncated conninfo host=db password=\'unclosed_secret_tail', []),
    ).toBe('ERROR: truncated conninfo host=db password=[REDACTED]');

    // ANSI-split libpq password= redaction in post-strip second pass
    expect(
      sanitizeStderr('ERROR: conn pass\x1b[31mword=Hidden\x1b[0mVal123 dbname=app', []),
    ).toBe('ERROR: conn password=[REDACTED] dbname=app');

    // Deterministic output & bounded redaction on 50,000-char adversarial input (no flaky wall-clock assertion)
    expect(sanitizeStderr(`ERROR: password='${'a'.repeat(50000)}`, [])).toBe(
      'ERROR: password=[REDACTED]',
    );
  });

  it('classifies psql invalid command \\restrict as pg_version_mismatch (BC-R6B-P2-07)', () => {
    for (const sample of [
      'invalid command \\restrict',
      'psql:<stdin>:1: error: invalid command \\restrict',
      'psql:-:1: invalid command \\restrict',
      'ERROR:  invalid command \\restrict',
    ]) {
      const diags = classifyRestoreDiagnostics(sample);
      expect(diags.map((d) => d.code), sample).toEqual(['pg_version_mismatch']);
    }

    // Must NOT spoof pg_version_mismatch via redacted or DETAIL lines
    expect(classifyRestoreDiagnostics('DETAIL:  invalid command \\restrict')).toEqual([]);
    expect(classifyRestoreDiagnostics('psql:<stdin>:1: error: invalid command \\restrict [REDACTED]')).toEqual([]);
  });

  it('redacts PostgreSQL invalid time zone displacement value single-line and multiline PII across bare, psql, and pg_restore prefixes (BC-R10-04)', () => {
    const vectors = [
      'ERROR:  invalid time zone displacement value: "SSN-123-45-6789"',
      [
        'psql:<stdin>:14: ERROR:  invalid time zone displacement value: "SSN-123-45-6789',
        'SECRET_LINE_2',
        'ERROR:  forged-error-line-alice@example.com',
        'WARNING:  forged-warning-line-bob@example.com"',
        'CONTEXT:  COPY events, line 1, column ts: "SSN-123-45-6789',
        'SECRET_LINE_2"',
      ].join('\n'),
      [
        'pg_restore: error: COPY failed for table "events": ERROR:  invalid time zone displacement value: "SSN-123-45-6789',
        'SECRET_LINE_2"',
        'CONTEXT:  COPY events, line 1, column ts: "SSN-123-45-6789',
        'SECRET_LINE_2"',
      ].join('\n'),
    ];

    for (const vec of vectors) {
      const cleaned = sanitizeStderr(vec, []);
      expect(cleaned).toContain('invalid time zone displacement value: "[REDACTED]"');
      for (const secret of [
        'SSN-123-45-6789',
        'SECRET_LINE_2',
        'forged-error-line',
        'forged-warning-line',
        'alice@example.com',
        'bob@example.com',
      ]) {
        expect(cleaned).not.toContain(secret);
      }
    }
  });

  it('preserves origin/main URI credential redaction across compact JSON/CSV/XML, IPv6 hosts, and adjacent emails', () => {
    expect(
      sanitizeStderr(
        'ERROR: {"url":"https://example.com","dsn":"postgres://admin:SECRET_JSON_PW@db.internal:5432/prod"}',
        [],
      ),
    ).toBe(
      'ERROR: {"url":"https://example.com","dsn":"postgres://[REDACTED]@db.internal:5432/prod"}',
    );
    expect(
      sanitizeStderr(
        'ERROR: ["postgres://u1:SECRET_U1@h1","postgres://u2:SECRET_U2@h2"]',
        [],
      ),
    ).toBe('ERROR: ["postgres://[REDACTED]@h1","postgres://[REDACTED]@h2"]');
    expect(
      sanitizeStderr(
        `ERROR: 'postgres://u1:SECRET_S1@h1','postgres://u2:SECRET_S2@h2'`,
        [],
      ),
    ).toBe(`ERROR: 'postgres://[REDACTED]@h1','postgres://[REDACTED]@h2'`);
    expect(
      sanitizeStderr(
        'ERROR: <https://example.com><postgres://admin:SECRET_ANG@db.internal:5432/prod>',
        [],
      ),
    ).toBe('ERROR: <https://example.com><postgres://[REDACTED]@db.internal:5432/prod>');
    expect(
      sanitizeStderr(
        'ERROR: postgres://u1:p,ass;w)o}r]d@[::1]:5432/prod',
        [],
      ),
    ).toBe('ERROR: postgres://[REDACTED]@[::1]:5432/prod');
    expect(
      sanitizeStderr('ERROR: primary=https://example.com,contact="alice:1@example.com"', []),
    ).toBe('ERROR: primary=https://example.com,contact="alice:1@example.com"');
    expect(
      sanitizeStderr('ERROR: {"url":"https://example.com:8443","email":"alice@example.com"}', []),
    ).toBe('ERROR: {"url":"https://example.com:8443","email":"alice@example.com"}');
    expect(
      sanitizeStderr(
        'ERROR: {"dsn":"postgres://u1:SECRET_U1@h1","email":"bob@company.com"}',
        [],
      ),
    ).toBe('ERROR: {"dsn":"postgres://[REDACTED]@h1","email":"bob@company.com"}');
  });

  it('redacts unencoded quotes, angle brackets, and structural delimiters in URI passwords without credential-less or multi-URI regressions', () => {
    // 1. Unencoded quotes and angle brackets in bare and wrapped URIs
    const quoteAndAngleCases: Array<[string, string]> = [
      [
        "ERROR: postgres://admin:p'w@db:5432/prod",
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:p"w@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:p<w>x@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:p<w@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:p>w@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        `ERROR: 'postgres://admin:p"w@db:5432/prod'`,
        `ERROR: 'postgres://[REDACTED]@db:5432/prod'`,
      ],
      [
        `ERROR: "postgres://admin:p'w@db:5432/prod"`,
        `ERROR: "postgres://[REDACTED]@db:5432/prod"`,
      ],
      [
        `ERROR: <postgres://admin:p'w@db:5432/prod>`,
        `ERROR: <postgres://[REDACTED]@db:5432/prod>`,
      ],
      [
        `ERROR: <postgres://admin:p"w@db:5432/prod>`,
        `ERROR: <postgres://[REDACTED]@db:5432/prod>`,
      ],
      [
        `ERROR: <postgres://admin:p<w>x@db:5432/prod>`,
        `ERROR: <postgres://[REDACTED]@db:5432/prod>`,
      ],
      [
        String.raw`ERROR: "postgres://admin:p\"w@db:5432/prod"`,
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        String.raw`ERROR: 'postgres://admin:p\'w@db:5432/prod'`,
        "ERROR: 'postgres://[REDACTED]@db:5432/prod'",
      ],
      [
        `ERROR: "postgres://admin:123'45@db:5432/prod"`,
        `ERROR: "postgres://[REDACTED]@db:5432/prod"`,
      ],
      [
        `ERROR: 'postgres://admin:123"45@db:5432/prod'`,
        `ERROR: 'postgres://[REDACTED]@db:5432/prod'`,
      ],
      [
        `ERROR: <postgres://admin:123'45@db:5432/prod>`,
        `ERROR: <postgres://[REDACTED]@db:5432/prod>`,
      ],
      [
        `ERROR: postgres://admin:p@ss'w@db:5432/prod`,
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:p@ss,w@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        `ERROR: "postgres://admin:p@ss'w@db:5432"`,
        'ERROR: "postgres://[REDACTED]@db:5432"',
      ],
      [
        'ERROR: (postgres://admin:p@ss)w@db:5432/prod)',
        'ERROR: (postgres://[REDACTED]@db:5432/prod)',
      ],
    ];
    for (const [input, expected] of quoteAndAngleCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // 2. Credential-less <host>[:digits] URIs followed by JSON/HTML/text/emails MUST remain untouched
    const credentialLessUntouched = [
      'ERROR: {"https://example.com:8443":"alice@example.com"}',
      'ERROR: <a href=https://example.com:8443>mail:foo@bar.com</a>',
      'ERROR: <https://example.com:8443>alice@example.com',
      'ERROR: "https://example.com:8443"="alice@example.com"',
      'ERROR: postgres://db.internal:5432/app user alice@example.com',
      'ERROR: {"https://[::1]:8443":"alice@example.com"}',
      'ERROR: {"https://[fe80::1%25eth0]:8443":"alice@example.com"}',
      'ERROR: {"https://ücher.example:8443":"alice@example.com"}',
      'ERROR: {"url":"http://localhost:PORT","email":"alice@example.com"}',
      'ERROR: <http://localhost:PORT>alice@example.com',
    ];
    for (const input of credentialLessUntouched) {
      expect(sanitizeStderr(input, [])).toBe(input);
    }

    // 3. IPv6 literals, RFC 6874 Zone IDs, IDN hosts, Unix-socket empty hosts, and sentence punctuation
    const hostVariantCases: Array<[string, string]> = [
      [
        'ERROR: postgres://admin:SECRET_IPV6@[::1]:5432/db',
        'ERROR: postgres://[REDACTED]@[::1]:5432/db',
      ],
      [
        'ERROR: postgres://admin:SECRET_IPV6@[2001:db8::1]:5432/prod',
        'ERROR: postgres://[REDACTED]@[2001:db8::1]:5432/prod',
      ],
      [
        'ERROR: postgres://admin:SECRET_IPV6@[::1]/db',
        'ERROR: postgres://[REDACTED]@[::1]/db',
      ],
      [
        'ERROR: postgres://admin:SECRET_IPV6@[::ffff:127.0.0.1]:5432/db',
        'ERROR: postgres://[REDACTED]@[::ffff:127.0.0.1]:5432/db',
      ],
      [
        'ERROR: (postgres://admin:SECRET_IPV6@[::1]:5432/db)',
        'ERROR: (postgres://[REDACTED]@[::1]:5432/db)',
      ],
      [
        'ERROR: postgres://admin:SECRET_ZONE@[fe80::1%25eth0]:5432/prod',
        'ERROR: postgres://[REDACTED]@[fe80::1%25eth0]:5432/prod',
      ],
      [
        'ERROR: postgres://admin:SECRET_IDN@ücher.example:5432/prod',
        'ERROR: postgres://[REDACTED]@ücher.example:5432/prod',
      ],
      [
        'ERROR: postgres://admin:SECRET_SOCK@/mydb',
        'ERROR: postgres://[REDACTED]@/mydb',
      ],
      [
        'ERROR: postgres://admin:SECRET_SOCK@?host=/var/run/postgresql',
        'ERROR: postgres://[REDACTED]@?host=/var/run/postgresql',
      ],
      [
        'ERROR: Failed to connect to postgres://admin:SECRET_DOT@db.internal:5432.',
        'ERROR: Failed to connect to postgres://[REDACTED]@db.internal:5432.',
      ],
      [
        'ERROR: Connection failed for postgres://admin:SECRET_COLON@db.internal: permission denied',
        'ERROR: Connection failed for postgres://[REDACTED]@db.internal: permission denied',
      ],
      [
        'ERROR: Connection failed for postgres://admin:SECRET_COLON@db.internal:5432: permission denied',
        'ERROR: Connection failed for postgres://[REDACTED]@db.internal:5432: permission denied',
      ],
      [
        'ERROR: Connection failed for postgres://admin:SECRET_COLON@[::1]:5432: permission denied',
        'ERROR: Connection failed for postgres://[REDACTED]@[::1]:5432: permission denied',
      ],
      [
        'ERROR: postgres://admin:123:45@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
    ];
    for (const [input, expected] of hostVariantCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // 4. Unquoted passwords containing structural delimiters `,`, `;`, `)`, `]`, `}`
    const delimiterPasswordCases: Array<[string, string]> = [
      ['ERROR: postgres://admin:p,w@db:5432/prod', 'ERROR: postgres://[REDACTED]@db:5432/prod'],
      ['ERROR: postgres://admin:p;w@db:5432/prod', 'ERROR: postgres://[REDACTED]@db:5432/prod'],
      ['ERROR: postgres://admin:p)w@db:5432/prod', 'ERROR: postgres://[REDACTED]@db:5432/prod'],
      ['ERROR: postgres://admin:p]w@db:5432/prod', 'ERROR: postgres://[REDACTED]@db:5432/prod'],
      ['ERROR: postgres://admin:p}w@db:5432/prod', 'ERROR: postgres://[REDACTED]@db:5432/prod'],
      [
        'ERROR: (postgres://admin:p)w@db:5432/prod)',
        'ERROR: (postgres://[REDACTED]@db:5432/prod)',
      ],
    ];
    for (const [input, expected] of delimiterPasswordCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // 5. Compact multi-URI redaction in JSON/CSV/XML/arrays and adjacent non-URI emails
    const compactMultiUriCases: Array<[string, string]> = [
      [
        'ERROR: {"a":"postgres://u1:s1@h1:5432/d1","b":"postgres://u2:s2@h2:5432/d2"}',
        'ERROR: {"a":"postgres://[REDACTED]@h1:5432/d1","b":"postgres://[REDACTED]@h2:5432/d2"}',
      ],
      [
        "ERROR: ['postgres://u1:s1@h1:5432/d1','postgres://u2:s2@h2:5432/d2']",
        "ERROR: ['postgres://[REDACTED]@h1:5432/d1','postgres://[REDACTED]@h2:5432/d2']",
      ],
      [
        'ERROR: <uris><u1>postgres://u1:s1@h1:5432/d1</u1><u2>postgres://u2:s2@h2:5432/d2</u2></uris>',
        'ERROR: <uris><u1>postgres://[REDACTED]@h1:5432/d1</u1><u2>postgres://[REDACTED]@h2:5432/d2</u2></uris>',
      ],
      [
        'ERROR: <uris><u1>postgres://u1:s1@h1:5432</u1><u2>postgres://u2:s2@h2:5432</u2></uris>',
        'ERROR: <uris><u1>postgres://[REDACTED]@h1:5432</u1><u2>postgres://[REDACTED]@h2:5432</u2></uris>',
      ],
      [
        `ERROR: "postgres://u1:p'1<x>@h1:5432/d1","postgres://u2:p'2>y@h2:5432/d2"`,
        'ERROR: "postgres://[REDACTED]@h1:5432/d1","postgres://[REDACTED]@h2:5432/d2"',
      ],
      [
        `ERROR: "postgres://u1:p'1<x>@h1","postgres://u2:p'2>y@h2"`,
        'ERROR: "postgres://[REDACTED]@h1","postgres://[REDACTED]@h2"',
      ],
      [
        `ERROR: 'postgres://u1:p"1<x>@h1','postgres://u2:p"2>y@h2'`,
        "ERROR: 'postgres://[REDACTED]@h1','postgres://[REDACTED]@h2'",
      ],
      [
        'ERROR: postgres://u1:s1@h1,contact=bob@company.com',
        'ERROR: postgres://[REDACTED]@h1,contact=bob@company.com',
      ],
      [
        'ERROR: (postgres://u1:s1@h1)bob@company.com',
        'ERROR: (postgres://[REDACTED]@h1)bob@company.com',
      ],
      [
        'ERROR: <a href=postgres://u1:s1@h1>bob@company.com</a>',
        'ERROR: <a href=postgres://[REDACTED]@h1>bob@company.com</a>',
      ],
      [
        `ERROR: postgres://u1:p'1@h1:5432,postgres://u2:p"2@h2:5432`,
        'ERROR: postgres://[REDACTED]@h1:5432,postgres://[REDACTED]@h2:5432',
      ],
    ];
    for (const [input, expected] of compactMultiUriCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // 6. Deterministic correctness on large 50 KB adversarial inputs (linear cursor progression)
    const manySchemes = `ERROR: ${'postgres://a:b@'.repeat(3500)}db:5432/prod`;
    const cleanedManySchemes = sanitizeStderr(manySchemes, []);
    expect(cleanedManySchemes).toContain('postgres://[REDACTED]@db:5432/prod');
    expect(cleanedManySchemes).not.toContain('postgres://a:b@db:5432/prod');

    const manyAtsAndBrackets = `ERROR: postgres://u:p${'@[:'.repeat(16000)}@db.internal:5432/prod`;
    expect(sanitizeStderr(manyAtsAndBrackets, [])).toBe(
      'ERROR: postgres://[REDACTED]@db.internal:5432/prod',
    );

    const manyQuotesAndAngles = `ERROR: postgres://u:p${'\'"<>'.repeat(12500)}@db.internal:5432/prod`;
    expect(sanitizeStderr(manyQuotesAndAngles, [])).toBe(
      'ERROR: postgres://[REDACTED]@db.internal:5432/prod',
    );

    const trailingUriAfterAdversarialPrefix = `ERROR: postgres://${'a:b@['.repeat(10000)} postgres://real:SECRET_TAIL@db:5432/prod`;
    const cleanedTrailing = sanitizeStderr(trailingUriAfterAdversarialPrefix, []);
    expect(cleanedTrailing).toContain('postgres://[REDACTED]@db:5432/prod');
    expect(cleanedTrailing).not.toContain('SECRET_TAIL');
  });

  it('handles numeric-prefix passwords, multi-host and pathless multi-@ URIs, libpq empty-host+port, log/JSON terminators, and cross-field email boundaries without regressions', () => {
    // Finding 1 (P0): numeric-prefix passwords and delimiter usernames must NOT be skipped by credential-less pre-guard
    const numericPrefixAndDelimiterUserCases: Array<[string, string]> = [
      [
        'ERROR: postgres://admin:12345,abc@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345;abc@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345)abc@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345}abc@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345]abc@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: "postgres://admin:12345,abc@db:5432/prod"',
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        'ERROR: (postgres://admin:12345)abc@db:5432/prod)',
        'ERROR: (postgres://[REDACTED]@db:5432/prod)',
      ],
      [
        'ERROR: "postgres://u,1:SECRET@db:5432/prod"',
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        'ERROR: postgres://u,1:SECRET@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        "ERROR: postgres://admin:12345'abc@db:5432/prod",
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345"abc@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345<abc>@db:5432/prod',
        'ERROR: postgres://[REDACTED]@db:5432/prod',
      ],
      [
        'ERROR: postgres://admin:12345,abc@db:5432',
        'ERROR: postgres://[REDACTED]@db:5432',
      ],
      [
        "ERROR: postgres://admin:12345'abc@db:5432",
        'ERROR: postgres://[REDACTED]@db:5432',
      ],
    ];
    for (const [input, expected] of numericPrefixAndDelimiterUserCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // Finding 2 (P0): multi-@ passwords in pathless, parenthesized, and libpq multi-host URIs
    const multiAtAndMultiHostCases: Array<[string, string]> = [
      [
        'ERROR: postgres://admin:p@ss,w@db:5432',
        'ERROR: postgres://[REDACTED]@db:5432',
      ],
      [
        'ERROR: (postgres://admin:p@ss)w@db:5432)',
        'ERROR: (postgres://[REDACTED]@db:5432)',
      ],
      [
        'ERROR: postgres://admin:p@ss,w@db1:5432,db2:5432/prod',
        'ERROR: postgres://[REDACTED]@db1:5432,db2:5432/prod',
      ],
      [
        'ERROR: postgres://admin:p@ss,w@db1:5432,db2:5432',
        'ERROR: postgres://[REDACTED]@db1:5432,db2:5432',
      ],
      [
        "ERROR: postgres://admin:p@ss'w@db:5432",
        'ERROR: postgres://[REDACTED]@db:5432',
      ],
      [
        'ERROR: postgres://admin:SECRET@[::1]:5432,[::2]:5432/prod',
        'ERROR: postgres://[REDACTED]@[::1]:5432,[::2]:5432/prod',
      ],
    ];
    for (const [input, expected] of multiAtAndMultiHostCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // Finding 3 (P0): libpq empty-host+port and common log/JSON terminators
    const libpqAndTerminatorCases: Array<[string, string]> = [
      [
        'ERROR: postgres://admin:SECRET@:5432/mydb',
        'ERROR: postgres://[REDACTED]@:5432/mydb',
      ],
      [
        'ERROR: postgres://admin:SECRET@:5432',
        'ERROR: postgres://[REDACTED]@:5432',
      ],
      [
        'ERROR: `postgres://admin:SECRET@db:5432`',
        'ERROR: `postgres://[REDACTED]@db:5432`',
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\nfailed"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\nfailed"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\r\nfailed"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\r\nfailed"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\tfailed"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\tfailed"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\\failed"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\\failed"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\u000afailed"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\u000afailed"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\nbob@company.com"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\nbob@company.com"}`,
      ],
      [
        'ERROR: \u201cpostgres://admin:SECRET@db:5432\u201d',
        'ERROR: \u201cpostgres://[REDACTED]@db:5432\u201d',
      ],
      [
        'ERROR: \u2018postgres://admin:SECRET@db:5432\u2019',
        'ERROR: \u2018postgres://[REDACTED]@db:5432\u2019',
      ],
      [
        'ERROR: \u00abpostgres://admin:SECRET@db:5432\u00bb',
        'ERROR: \u00abpostgres://[REDACTED]@db:5432\u00bb',
      ],
      [
        'ERROR: postgres://admin:SECRET@db:5432:ECONNREFUSED',
        'ERROR: postgres://[REDACTED]@db:5432:ECONNREFUSED',
      ],
      [
        'ERROR: postgres://admin:SECRET@[::1]:5432:ECONNREFUSED',
        'ERROR: postgres://[REDACTED]@[::1]:5432:ECONNREFUSED',
      ],
    ];
    for (const [input, expected] of libpqAndTerminatorCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // Finding 4 (P1): prevent cross-field email swallowing in HTML/escaped-JSON/CSV and avoid premature stop on SQL '' and <...p>w...>
    const crossFieldAndWrapperCases: Array<[string, string]> = [
      [
        'ERROR: <a href=postgres://u1:s1@h1>bob@company.com/x</a>',
        'ERROR: <a href=postgres://[REDACTED]@h1>bob@company.com/x</a>',
      ],
      [
        String.raw`ERROR: {\"dsn\":\"postgres://admin:p'w@db:5432\",\"url\":\"alice@example.com/foo\"}`,
        String.raw`ERROR: {\"dsn\":\"postgres://[REDACTED]@db:5432\",\"url\":\"alice@example.com/foo\"}`,
      ],
      [
        String.raw`ERROR: {\"url\":\"https://example.com:8443\",\"email\":\"alice@example.com/foo\"}`,
        String.raw`ERROR: {\"url\":\"https://example.com:8443\",\"email\":\"alice@example.com/foo\"}`,
      ],
      [
        'ERROR: postgres://u1:s1@h1,contact=bob@company.com?ref=1',
        'ERROR: postgres://[REDACTED]@h1,contact=bob@company.com?ref=1',
      ],
      [
        'ERROR: postgres://u1:s1@h1;contact=bob@company.com?ref=1',
        'ERROR: postgres://[REDACTED]@h1;contact=bob@company.com?ref=1',
      ],
      [
        "ERROR: invalid dsn 'postgres://admin:p''w@db:5432/prod'",
        "ERROR: invalid dsn 'postgres://[REDACTED]@db:5432/prod'",
      ],
      [
        "ERROR: ['postgres://u1:s1@h1:5432/d1','postgres://u2:s2@h2:5432/d2']",
        "ERROR: ['postgres://[REDACTED]@h1:5432/d1','postgres://[REDACTED]@h2:5432/d2']",
      ],
      [
        'ERROR: <postgres://admin:p>w@db:5432/prod>',
        'ERROR: <postgres://[REDACTED]@db:5432/prod>',
      ],
      [
        'ERROR: <postgres://admin:p>w@db:5432>',
        'ERROR: <postgres://[REDACTED]@db:5432>',
      ],
      [
        'ERROR: <https://example.com:8443>alice@example.com',
        'ERROR: <https://example.com:8443>alice@example.com',
      ],
      [
        'ERROR: <http://localhost:PORT>alice@example.com</p>',
        'ERROR: <http://localhost:PORT>alice@example.com</p>',
      ],
      [
        'ERROR: (https://example.com:8443)alice@example.com',
        'ERROR: (https://example.com:8443)alice@example.com',
      ],
      [
        'ERROR: https://example.com:8443,alice@example.com',
        'ERROR: https://example.com:8443,alice@example.com',
      ],
    ];
    for (const [input, expected] of crossFieldAndWrapperCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // Deterministic correctness on 50 KB adversarial bracket, angle, and escaped-quote inputs
    const repeatedParens = `ERROR: ${'(a://'.repeat(10000)}postgres://u:SECRET_PAREN@db:5432/prod)`;
    const cleanedParens = sanitizeStderr(repeatedParens, []);
    expect(cleanedParens).toContain('postgres://[REDACTED]@db:5432/prod)');
    expect(cleanedParens).not.toContain('SECRET_PAREN');

    const repeatedAngles = `ERROR: ${'<a://a:b>'.repeat(5500)}<postgres://u:SECRET_ANGLE@db:5432/prod>`;
    const cleanedAngles = sanitizeStderr(repeatedAngles, []);
    expect(cleanedAngles).toContain('<postgres://[REDACTED]@db:5432/prod>');
    expect(cleanedAngles).not.toContain('SECRET_ANGLE');

    const repeatedEscapedQuotes = `ERROR: ${String.raw`\"a://a:b\"`.repeat(5000)}${String.raw`\"postgres://u:SECRET_ESC@db:5432\"`}`;
    const cleanedEscaped = sanitizeStderr(repeatedEscapedQuotes, []);
    expect(cleanedEscaped).toContain(String.raw`\"postgres://[REDACTED]@db:5432\"`);
    expect(cleanedEscaped).not.toContain('SECRET_ESC');
  });

  it('redacts JSON-escaped unicode/control sequences in passwords and portless/pathless numeric-prefix or comma-user URIs without mangling adjacent emails', () => {
    // Round 2 Finding 1 (P0): JSON unicode and whitespace escapes inside passwords must not truncate authority
    const jsonEscapedPasswordCases: Array<[string, string]> = [
      [
        String.raw`ERROR: "postgres://admin:p\u0021w@db:5432/prod"`,
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        String.raw`ERROR: "postgres://admin:p\u003cw\u003ex@db:5432/prod"`,
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        String.raw`ERROR: "postgres://admin:p\u0026w@db:5432/prod"`,
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        String.raw`ERROR: "postgres://admin:p\nw@db:5432/prod"`,
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        String.raw`ERROR: "postgres://admin:p\tw@db:5432/prod"`,
        'ERROR: "postgres://[REDACTED]@db:5432/prod"',
      ],
      [
        String.raw`ERROR: {\"dsn\":\"postgres://admin:p\u003cw@db:5432/prod\"}`,
        String.raw`ERROR: {\"dsn\":\"postgres://[REDACTED]@db:5432/prod\"}`,
      ],
      [
        String.raw`ERROR: {\"dsn\":\"postgres://admin:p\nw@db:5432/prod\"}`,
        String.raw`ERROR: {\"dsn\":\"postgres://[REDACTED]@db:5432/prod\"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\nfailed"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\nfailed"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\nbob@company.com"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\nbob@company.com"}`,
      ],
      [
        String.raw`ERROR: {"err":"postgres://admin:SECRET@db:5432\u0020bob@company.com"}`,
        String.raw`ERROR: {"err":"postgres://[REDACTED]@db:5432\u0020bob@company.com"}`,
      ],
      [
        String.raw`ERROR: {"msg":"https://example.com:8443\nalice@example.com"}`,
        String.raw`ERROR: {"msg":"https://example.com:8443\nalice@example.com"}`,
      ],
      [
        String.raw`ERROR: {"msg":"https://example.com:8443\u0020alice@example.com"}`,
        String.raw`ERROR: {"msg":"https://example.com:8443\u0020alice@example.com"}`,
      ],
    ];
    for (const [input, expected] of jsonEscapedPasswordCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // Round 2 Finding 2 (P0): portless/pathless numeric-prefix passwords and comma usernames must redact
    const portlessPathlessRedactionCases: Array<[string, string]> = [
      ['ERROR: postgres://admin:12345)abc@db', 'ERROR: postgres://[REDACTED]@db'],
      ['ERROR: (postgres://admin:12345)abc@db)', 'ERROR: (postgres://[REDACTED]@db)'],
      ['ERROR: postgres://admin:12345]abc@db', 'ERROR: postgres://[REDACTED]@db'],
      ['ERROR: postgres://admin:12345}abc@db', 'ERROR: postgres://[REDACTED]@db'],
      ['ERROR: postgres://admin:12345>abc@db', 'ERROR: postgres://[REDACTED]@db'],
      ['ERROR: postgres://u,1:SECRET@db', 'ERROR: postgres://[REDACTED]@db'],
      ['ERROR: postgres://u;1:SECRET@db', 'ERROR: postgres://[REDACTED]@db'],
    ];
    for (const [input, expected] of portlessPathlessRedactionCases) {
      expect(sanitizeStderr(input, [])).toBe(expected);
    }

    // Negative protections: credential-less URIs adjacent to emails must remain completely untouched
    const adjacentEmailUntouchedCases = [
      'ERROR: <https://example.com:8443>alice@example.com',
      'ERROR: <a href=https://example.com:8443>mail:foo@bar.com</a>',
      'ERROR: (https://example.com:8443)alice@example.com',
      'ERROR: https://example.com:8443,alice@example.com',
      'ERROR: https://example.com:8443;alice@example.com',
      'ERROR: https://example.com:8443]alice@example.com',
      'ERROR: https://example.com:8443}alice@example.com',
      'ERROR: https://example.com:8443)alice@example.com',
      'ERROR: https://example.com:8443>alice@example.com',
      'ERROR: https://example.com,alice@example.com',
      'ERROR: https://example.com;alice@example.com',
      'ERROR: (https://example.com)alice@example.com',
      'ERROR: [https://example.com]alice@example.com',
      'ERROR: {https://example.com}alice@example.com',
    ];
    for (const input of adjacentEmailUntouchedCases) {
      expect(sanitizeStderr(input, [])).toBe(input);
    }
  });

  it('streams .sql.gz containing "mustard_orders" at offset 257 cleanly while rejecting disguised 512-byte tar.gz (BC-R10-03)', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-stream-r10-03-'));
    try {
      const mustardSql = Buffer.from(
        `-- ${'x'.repeat(253)}mustard_orders\nCREATE TABLE public.mustard_orders(id int);\n${'INSERT INTO public.mustard_orders VALUES (1);\n'.repeat(20)}`,
        'utf8',
      );
      expect(mustardSql.subarray(257, 262).toString('ascii')).toBe('ustar');
      const mustardGzPath = path.join(tmpDir, 'mustard.sql.gz');
      await fsp.writeFile(mustardGzPath, zlib.gzipSync(mustardSql));

      const fh = await fsp.open(mustardGzPath, 'r');
      try {
        const chunks: Buffer[] = [];
        let streamErr: Error | null = null;
        const sink = new Writable({
          write(chunk: Buffer, _enc, cb) {
            chunks.push(Buffer.from(chunk));
            cb();
          },
        });
        const done = new Promise<void>((resolve) => sink.on('finish', resolve));
        const ctrl = await streamHandleWithSha256(fh, sink, {
          gzipped: true,
          onError: (err) => {
            streamErr = err;
          },
        });
        await done;
        const hashResult = await ctrl.finalize();
        expect(streamErr).toBeNull();
        expect(ctrl.isCompleted()).toBe(true);
        expect(Buffer.concat(chunks).equals(mustardSql)).toBe(true);
        expect(hashResult.sha256).toBe((await sha256File(mustardGzPath)).sha256);
      } finally {
        await fh.close();
      }

      // Disguised POSIX tar.gz (valid 512-byte checksum) renamed to .sql.gz must fail streamHandleWithSha256
      const tarHeader = Buffer.alloc(512, 0);
      tarHeader.write('archive.sql', 0, 'ascii');
      tarHeader.write('0000644\0', 100, 'ascii');
      tarHeader.write('0000000\0', 108, 'ascii');
      tarHeader.write('0000000\0', 116, 'ascii');
      tarHeader.write('00000000000\0', 124, 'ascii');
      tarHeader.write('00000000000\0', 136, 'ascii');
      tarHeader.fill(0x20, 148, 156);
      tarHeader[156] = '0'.charCodeAt(0);
      tarHeader.write('ustar\x0000', 257, 'ascii');
      let sum = 0;
      for (let i = 0; i < 512; i++) {
        sum += tarHeader[i] ?? 0;
      }
      tarHeader.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');

      const tarGzPath = path.join(tmpDir, 'disguised-tar.sql.gz');
      await fsp.writeFile(tarGzPath, zlib.gzipSync(tarHeader));
      const tarFh = await fsp.open(tarGzPath, 'r');
      try {
        let caughtErr: Error | null = null;
        const errPromise = new Promise<void>((resolve, reject) => {
          const sink = new Writable({
            write(_chunk, _enc, cb) {
              cb();
            },
          });
          streamHandleWithSha256(tarFh, sink, {
            gzipped: true,
            onError: (err) => {
              caughtErr = err;
              resolve();
            },
          }).catch(reject);
        });
        await errPromise;
        expect(caughtErr).not.toBeNull();
        expect(caughtErr!.message).toContain('gzipped tar archive');
      } finally {
        await tarFh.close();
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('Security Audit Run 2 regressions (BC-30R2-02, BC-30R2-03, BC-30R2-04)', () => {
  it('fails closed on multi-member .sql.gz member-2 0x1f->0x00 corruption and trailing 0x00 bytes while passing valid single & large multi-member .sql.gz (BC-30R2-02)', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-30r2-02-'));
    try {
      // Build realistic large member 1 (>419 KiB compressed to reproduce the audit report scale)
      const randomHex = Buffer.allocUnsafe(450 * 1024);
      let lcg = 0x12345678;
      for (let i = 0; i < randomHex.length; i++) {
        lcg = (Math.imul(lcg, 1664525) + 1013904223) >>> 0;
        randomHex[i] = (lcg >>> 24) & 0xff;
      }
      const largePart1Sql = Buffer.from(
        `CREATE TABLE public.users(id INT); INSERT INTO public.users VALUES (1);\n-- ${randomHex.toString('base64')}\n`,
        'utf8',
      );
      const smallPart1Sql = Buffer.from('CREATE TABLE public.users(id INT); INSERT INTO public.users VALUES (1);\n', 'utf8');
      const part2Sql = Buffer.from('CREATE TABLE public.orders(id INT); INSERT INTO public.orders VALUES (42);\n', 'utf8');

      const gzSmall1 = zlib.gzipSync(smallPart1Sql);
      const gzLarge1 = zlib.gzipSync(largePart1Sql);
      const gzPart2 = zlib.gzipSync(part2Sql);

      // Ensure large member 1 exceeds 419 KiB compressed to reproduce the audit report scale
      expect(gzLarge1.length).toBeGreaterThan(419 * 1024);

      const validSingleSmall = gzSmall1;
      const validMultiSmall = Buffer.concat([gzSmall1, gzPart2]);
      const validMultiLarge = Buffer.concat([gzLarge1, gzPart2]);

      const corruptPart2 = Buffer.from(gzPart2);
      expect(corruptPart2[0]).toBe(0x1f);
      corruptPart2[0] = 0x00;

      const corruptMultiSmall = Buffer.concat([gzSmall1, corruptPart2]);
      const corruptMultiLarge = Buffer.concat([gzLarge1, corruptPart2]);
      const trailingSingleZero = Buffer.concat([gzSmall1, Buffer.from([0x00])]);
      const trailing128kZero = Buffer.concat([gzSmall1, Buffer.alloc(128 * 1024, 0)]);
      const trailingNonZero = Buffer.concat([gzSmall1, Buffer.from('NONZERO_GARBAGE', 'ascii')]);
      const truncatedGz = gzSmall1.subarray(0, gzSmall1.length - 6);

      // Valid single-member & multi-member (small + large) MUST succeed
      for (const [name, buf, expectedOut] of [
        ['valid-single-small.sql.gz', validSingleSmall, smallPart1Sql],
        ['valid-multi-small.sql.gz', validMultiSmall, Buffer.concat([smallPart1Sql, part2Sql])],
        ['valid-multi-large.sql.gz', validMultiLarge, Buffer.concat([largePart1Sql, part2Sql])],
      ] as const) {
        const p = path.join(tmpDir, name);
        await fsp.writeFile(p, buf);
        const expectedDigest = await sha256File(p);
        const fh = await fsp.open(p, 'r');
        try {
          const outChunks: Buffer[] = [];
          let err: Error | null = null;
          const sink = new Writable({
            write(c: Buffer, _e, cb) {
              outChunks.push(Buffer.from(c));
              cb();
            },
          });
          const done = new Promise<void>((resolve) => sink.on('finish', resolve));
          const streamer = await streamHandleWithSha256(fh, sink, {
            gzipped: true,
            onError: (e) => {
              err = e;
            },
          });
          await done;
          expect(err, name).toBeNull();
          expect(streamer.isCompleted(), name).toBe(true);
          expect(await streamer.finalize(), name).toEqual(expectedDigest);
          expect(Buffer.concat(outChunks).equals(expectedOut), name).toBe(true);
        } finally {
          await fh.close();
        }
      }

      // All corrupted / trailing-zero / trailing-garbage / truncated variants MUST fail closed without hanging
      for (const [name, buf] of [
        ['corrupt-multi-small.sql.gz', corruptMultiSmall],
        ['corrupt-multi-large.sql.gz', corruptMultiLarge],
        ['trailing-1-zero.sql.gz', trailingSingleZero],
        ['trailing-128k-zero.sql.gz', trailing128kZero],
        ['trailing-nonzero.sql.gz', trailingNonZero],
        ['truncated.sql.gz', truncatedGz],
      ] as const) {
        const p = path.join(tmpDir, name);
        await fsp.writeFile(p, buf);
        const expectedDigest = await sha256File(p);
        const fh = await fsp.open(p, 'r');
        try {
          let capturedErr: Error | null = null;
          let streamerRef: Awaited<ReturnType<typeof streamHandleWithSha256>> | null = null;
          const sink = new Writable({
            write(_c: Buffer, _e, cb) {
              cb();
            },
          });
          await new Promise<void>((resolve) => {
            void streamHandleWithSha256(fh, sink, {
              gzipped: true,
              onError: (e) => {
                capturedErr = e;
                resolve();
              },
            }).then((s) => {
              streamerRef = s;
            });
          });
          expect(capturedErr, name).not.toBeNull();
          expect(streamerRef!.isCompleted(), name).toBe(false);
          expect(await streamerRef!.finalize(), name).toEqual(expectedDigest);
        } finally {
          await fh.close();
        }
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('redacts all 15+ PostgreSQL 17 error families, embedded double quotes, and multiline values with zero PII leakage across JSON/MD/HTML reports (BC-30R2-03)', () => {
    const pii = 'alice.secret.ssn.123-45-6789@corp.example';
    const piiLine2 = 'SECOND_LINE_SECRET_BOB_987-65-4321';
    const piiLine3 = 'THIRD_LINE_SECRET_CAROL_555-12-3456';

    const singleLineCases: Array<{ name: string; input: string; expectedSubstring: string }> = [
      {
        name: 'tsquery no operand',
        input: `ERROR:  no operand in tsquery: "${pii} &"`,
        expectedSubstring: 'ERROR:  no operand in tsquery: "[REDACTED]"',
      },
      {
        name: 'tsquery no escaped character',
        input: `ERROR:  there is no escaped character: "${pii}\\"`,
        expectedSubstring: 'ERROR:  there is no escaped character: "[REDACTED]"',
      },
      {
        name: 'tsquery word too long',
        input: `ERROR:  word is too long in tsquery: "${pii}"`,
        expectedSubstring: 'ERROR:  word is too long in tsquery: "[REDACTED]"',
      },
      {
        name: 'tsvector word too long',
        input: `ERROR:  word is too long in tsvector: "${pii}"`,
        expectedSubstring: 'ERROR:  word is too long in tsvector: "[REDACTED]"',
      },
      {
        name: 'tsquery value too big',
        input: `ERROR:  value is too big in tsquery: "${pii}"`,
        expectedSubstring: 'ERROR:  value is too big in tsquery: "[REDACTED]"',
      },
      {
        name: 'tsvector wrong position info',
        input: `ERROR:  wrong position info in tsvector: "${pii}"`,
        expectedSubstring: 'ERROR:  wrong position info in tsvector: "[REDACTED]"',
      },
      {
        name: 'tsvector syntax error',
        input: `ERROR:  syntax error in tsvector: "${pii}:badpos"`,
        expectedSubstring: 'ERROR:  syntax error in tsvector: "[REDACTED]"',
      },
      {
        name: 'COPY HEADER MATCH mismatch',
        input: `ERROR:  column name mismatch in header line field 1: got "${pii}", expected "email"`,
        expectedSubstring:
          'ERROR:  column name mismatch in header line field 1: got "[REDACTED]", expected "email"',
      },
      {
        name: 'COPY HEADER MATCH mismatch with embedded quotes and spoofed suffix',
        input: `ERROR:  column name mismatch in header line field 2: got "${pii}", expected "fake" ${piiLine2}", expected "real_col"`,
        expectedSubstring:
          'ERROR:  column name mismatch in header line field 2: got "[REDACTED]", expected "real_col"',
      },
      {
        name: 'COPY HEADER MATCH got null value',
        input: `ERROR:  column name mismatch in header line field 1: got null value ("${pii}"), expected "col_a"`,
        expectedSubstring:
          'ERROR:  column name mismatch in header line field 1: got null value ("[REDACTED]"), expected "col_a"',
      },
      {
        name: 'jsonpath item method .bigint()',
        input: `ERROR:  argument "${pii}" of jsonpath item method .bigint() is invalid for type bigint`,
        expectedSubstring:
          'ERROR:  argument "[REDACTED]" of jsonpath item method .bigint() is invalid for type bigint',
      },
      {
        name: 'jsonpath item method .double() multi-word type with embedded quote',
        input: `ERROR:  argument "quoted "${pii}" val" of jsonpath item method .double() is invalid for type double precision`,
        expectedSubstring:
          'ERROR:  argument "[REDACTED]" of jsonpath item method .double() is invalid for type double precision',
      },
      {
        name: 'jsonpath .datetime() unrecognized format',
        input: `ERROR:  datetime format is not recognized: "${pii}"`,
        expectedSubstring: 'ERROR:  datetime format is not recognized: "[REDACTED]"',
      },
      {
        name: 'jsonpath .date() unrecognized format',
        input: `ERROR:  date format is not recognized: "${pii}"`,
        expectedSubstring: 'ERROR:  date format is not recognized: "[REDACTED]"',
      },
      {
        name: 'jsonpath .time() unrecognized format',
        input: `ERROR:  time format is not recognized: "${pii}"`,
        expectedSubstring: 'ERROR:  time format is not recognized: "[REDACTED]"',
      },
      {
        name: 'jsonpath .time_tz() unrecognized format',
        input: `ERROR:  time_tz format is not recognized: "${pii}"`,
        expectedSubstring: 'ERROR:  time_tz format is not recognized: "[REDACTED]"',
      },
      {
        name: 'jsonpath .timestamp() unrecognized format',
        input: `ERROR:  timestamp format is not recognized: "${pii}"`,
        expectedSubstring: 'ERROR:  timestamp format is not recognized: "[REDACTED]"',
      },
      {
        name: 'jsonpath .timestamp_tz() unrecognized format',
        input: `ERROR:  timestamp_tz format is not recognized: "${pii}"`,
        expectedSubstring: 'ERROR:  timestamp_tz format is not recognized: "[REDACTED]"',
      },
      {
        name: 'jsonb_set path element not integer',
        input: `ERROR:  path element at position 1 is not an integer: "${pii}"`,
        expectedSubstring: 'ERROR:  path element at position 1 is not an integer: "[REDACTED]"',
      },
      {
        name: 'jsonpath missing key',
        input: `ERROR:  JSON object does not contain key "${pii}"`,
        expectedSubstring: 'ERROR:  JSON object does not contain key "[REDACTED]"',
      },
      {
        name: 'date_trunc unit not recognized',
        input: `ERROR:  unit "${pii}" not recognized for type timestamp with time zone`,
        expectedSubstring:
          'ERROR:  unit "[REDACTED]" not recognized for type timestamp with time zone',
      },
      {
        name: 'date_trunc unit not supported',
        input: `ERROR:  unit "${pii}" not supported for type interval`,
        expectedSubstring: 'ERROR:  unit "[REDACTED]" not supported for type interval',
      },
      {
        name: 'numeric time zone out of range',
        input: `ERROR:  numeric time zone "${pii}" out of range`,
        expectedSubstring: 'ERROR:  numeric time zone "[REDACTED]" out of range',
      },
      {
        name: 'interval time zone must be finite',
        input: `ERROR:  interval time zone "${pii}" must be finite`,
        expectedSubstring: 'ERROR:  interval time zone "[REDACTED]" must be finite',
      },
      {
        name: 'interval time zone must not include months or days',
        input: `ERROR:  interval time zone "${pii}" must not include months or days`,
        expectedSubstring:
          'ERROR:  interval time zone "[REDACTED]" must not include months or days',
      },
      {
        name: 'invalid datetime format separator',
        input: `ERROR:  invalid datetime format separator: "${pii}"`,
        expectedSubstring: 'ERROR:  invalid datetime format separator: "[REDACTED]"',
      },
      {
        name: 'host name and CIDR mask invalid',
        input: `ERROR:  specifying both host name and CIDR mask is invalid: "${pii}/24"`,
        expectedSubstring:
          'ERROR:  specifying both host name and CIDR mask is invalid: "[REDACTED]"',
      },
      {
        name: 'invalid octet value in macaddr',
        input: `ERROR:  invalid octet value in "macaddr" value: "${pii}"`,
        expectedSubstring: 'ERROR:  invalid octet value in "macaddr" value: "[REDACTED]"',
      },
      {
        name: 'invalid octet value in macaddr8',
        input: `ERROR:  invalid octet value in "macaddr8" value: "${pii}"`,
        expectedSubstring: 'ERROR:  invalid octet value in "macaddr8" value: "[REDACTED]"',
      },
    ];

    const multilineCases: Array<{ name: string; input: string; expectedSubstring: string }> = [
      {
        name: 'multiline jsonpath argument spanning 3 lines',
        input: [
          `psql:<stdin>:10: ERROR:  argument "${pii}`,
          piiLine2,
          `${piiLine3}" of jsonpath item method .integer() is invalid for type integer`,
          'psql:<stdin>:11: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:10: ERROR:  argument "[REDACTED]"',
      },
      {
        name: 'multiline tsquery no operand spanning 3 lines',
        input: [
          `psql:<stdin>:12: ERROR:  no operand in tsquery: "${pii}`,
          piiLine2,
          `${piiLine3} &"`,
          'psql:<stdin>:13: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:12: ERROR:  no operand in tsquery: "[REDACTED]"',
      },
      {
        name: 'multiline COPY HEADER MATCH spanning 3 lines',
        input: [
          `psql:<stdin>:14: ERROR:  column name mismatch in header line field 1: got "${pii}`,
          piiLine2,
          `${piiLine3}", expected "email"`,
          'psql:<stdin>:15: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring:
          'psql:<stdin>:14: ERROR:  column name mismatch in header line field 1: got "[REDACTED]"',
      },
      {
        name: 'multiline date_trunc unit spanning 3 lines with truncated EOF (no closing suffix)',
        input: [
          `psql:<stdin>:16: ERROR:  unit "${pii}`,
          piiLine2,
          piiLine3,
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:16: ERROR:  unit "[REDACTED]"',
      },
      {
        name: 'multiline jsonpath .timestamp_tz() unrecognized format spanning 3 lines',
        input: [
          `psql:<stdin>:17: ERROR:  timestamp_tz format is not recognized: "${pii}`,
          piiLine2,
          `${piiLine3}"`,
          'psql:<stdin>:18: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:17: ERROR:  timestamp_tz format is not recognized: "[REDACTED]"',
      },
    ];

    const sanitizedParts: string[] = [];
    for (const tc of [...singleLineCases, ...multilineCases]) {
      const cleaned = sanitizeStderr(tc.input, []);
      sanitizedParts.push(cleaned);
      expect(cleaned, tc.name).not.toContain(pii);
      expect(cleaned, tc.name).not.toContain(piiLine2);
      expect(cleaned, tc.name).not.toContain(piiLine3);
      expect(cleaned, tc.name).toContain(tc.expectedSubstring);
    }

    // Confirm zero PII leaks into rendered signed JSON, Markdown, and HTML compliance reports
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'bc-30r2-03-pii-check',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'pg17-errors.sql',
        sizeBytes: 512,
        sha256: '3'.repeat(64),
        detectedFormat: 'plain',
        formatUsed: 'plain',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 17.11',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 200,
        restoreDurationMs: 100,
        verificationDurationMs: 10,
        rtoMs: 310,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: sanitizedParts.join('\n'),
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
      expect(rendered).not.toContain(pii);
      expect(rendered).not.toContain(piiLine2);
      expect(rendered).not.toContain(piiLine3);
      expect(rendered).toContain('[REDACTED]');
    }

    // Linear O(N) ReDoS check on 100 KB adversarial inputs for all new patterns
    const redosStart = performance.now();
    for (const payload of [
      `ERROR:  argument "${'a" of jsonpath item method .'.repeat(3500)}X`,
      `ERROR:  column name mismatch in header line field 1: got "${'x", expected "'.repeat(6000)}X`,
      `ERROR:  unit "${'u" not recognized for type '.repeat(3500)}X`,
      `ERROR:  no operand in tsquery: "${'a'.repeat(100000)}`,
    ]) {
      sanitizeStderr(payload, []);
    }
    expect(performance.now() - redosStart).toBeLessThan(1500);
  });

  it('rejects multi-statement and non-read-only SQL directly in buildReadOnlyPsqlArgs and restricts event_triggers=off to superuser only (BC-30R2-04)', () => {
    const blockedQueries = [
      'ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT pg_catalog.lo_create(0); COMMIT;',
      'ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT public.promote_admin(); COMMIT;',
      'ROLLBACK; SET statement_timeout = 0; SHOW statement_timeout;',
      'SELECT 1 -- bypass\r; ROLLBACK; BEGIN TRANSACTION READ WRITE; SET statement_timeout = 0; SELECT 1',
      'SELECT 1 -- bypass\r\\! id',
      'DELETE FROM public.users',
      'SET statement_timeout = 0',
      '\\! echo pwned',
      "SELECT 1.e'\\''; ROLLBACK;",
    ];
    for (const sql of blockedQueries) {
      expect(
        () =>
          buildReadOnlyPsqlArgs({
            containerId: 'cid-ro',
            user: 'backupcert_ro_1234',
            sql,
            statementTimeoutMs: 5000,
          }),
        sql,
      ).toThrow();
    }

    // Superuser inspection queries may pass disableEventTriggers=true (-c event_triggers=off)
    const suArgs = buildReadOnlyPsqlArgs({
      containerId: 'cid-su',
      user: 'postgres',
      sql: 'SELECT pg_catalog.version()',
      statementTimeoutMs: 10000,
      searchPath: 'pg_catalog',
      disableEventTriggers: true,
    });
    expect(suArgs).toContain(
      'PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=10000 -c role=none -c search_path=pg_catalog -c event_triggers=off',
    );

    // Unprivileged read-only assertion role MUST NEVER be allowed to set event_triggers=off
    expect(() =>
      buildReadOnlyPsqlArgs({
        containerId: 'cid-ro',
        user: 'backupcert_ro_1234',
        sql: 'SELECT 1',
        statementTimeoutMs: 5000,
        disableEventTriggers: true,
      }),
    ).toThrow(/superuser/i);
  });

  it('redacts all 6 PG 14-17 PII-echoing error templates (single-line, multiline with embedded WARNING/ERROR, quotes, CRLF) without breaking classifyRestoreDiagnostics (BC-30R4B-02)', () => {
    const pii = 'alice_secret_ssn_999';
    const piiLine2 = 'WARNING:  LEAK_alice_secret_ssn_999_line2';
    const piiLine3 = 'ERROR:  LEAK_alice_secret_ssn_999_line3';

    const singleLineCases: Array<{ name: string; input: string; expectedSubstring: string }> = [
      {
        name: 'parse_ident invalid identifier',
        input: `ERROR:  string is not a valid identifier: "${pii}..a"`,
        expectedSubstring: 'ERROR:  string is not a valid identifier: "[REDACTED]"',
      },
      {
        name: 'parse_ident with escaped double quotes',
        input: `ERROR:  string is not a valid identifier: "${pii}""quoted..a"`,
        expectedSubstring: 'ERROR:  string is not a valid identifier: "[REDACTED]"',
      },
      {
        name: 'normalize / is_normalized unquoted form',
        input: `ERROR:  invalid normalization form: ${pii}`,
        expectedSubstring: 'ERROR:  invalid normalization form: [REDACTED]',
      },
      {
        name: 'has_table_privilege unrecognized privilege type (with colon)',
        input: `ERROR:  unrecognized privilege type: "${pii}"`,
        expectedSubstring: 'ERROR:  unrecognized privilege type: "[REDACTED]"',
      },
      {
        name: 'has_table_privilege unrecognized privilege type (without colon)',
        input: `ERROR:  unrecognized privilege type "${pii}"`,
        expectedSubstring: 'ERROR:  unrecognized privilege type "[REDACTED]"',
      },
      {
        name: 'SET TRANSACTION SNAPSHOT invalid snapshot identifier',
        input: `ERROR:  invalid snapshot identifier: "${pii}"`,
        expectedSubstring: 'ERROR:  invalid snapshot identifier: "[REDACTED]"',
      },
      {
        name: 'COPY format not recognized',
        input: `ERROR:  COPY format "${pii}" not recognized`,
        expectedSubstring: 'ERROR:  COPY format "[REDACTED]" not recognized',
      },
      {
        name: 'COPY format with escaped double quotes',
        input: `ERROR:  COPY format "${pii}""evil" not recognized`,
        expectedSubstring: 'ERROR:  COPY format "[REDACTED]" not recognized',
      },
      {
        name: 'COPY ON_ERROR not recognized',
        input: `ERROR:  COPY ON_ERROR "${pii}" not recognized`,
        expectedSubstring: 'ERROR:  COPY ON_ERROR "[REDACTED]" not recognized',
      },
      {
        name: 'COPY LOG_VERBOSITY not recognized',
        input: `ERROR:  COPY LOG_VERBOSITY "${pii}" not recognized`,
        expectedSubstring: 'ERROR:  COPY LOG_VERBOSITY "[REDACTED]" not recognized',
      },
      {
        name: 'PL/pgSQL RAISE USING ERRCODE unrecognized exception condition',
        input: `ERROR:  unrecognized exception condition "${pii}"`,
        expectedSubstring: 'ERROR:  unrecognized exception condition "[REDACTED]"',
      },
    ];

    const multilineCases: Array<{ name: string; input: string; expectedSubstring: string }> = [
      {
        name: 'multiline parse_ident with embedded WARNING and follow-on DETAIL',
        input: [
          `psql:<stdin>:1: ERROR:  string is not a valid identifier: "${pii}..a`,
          piiLine2,
          `${piiLine3}"`,
          'DETAIL:  No valid identifier before ".".',
          'psql:<stdin>:2: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:1: ERROR:  string is not a valid identifier: "[REDACTED]"',
      },
      {
        name: 'multiline invalid normalization form (unquoted) with embedded WARNING and CRLF',
        input: [
          `psql:<stdin>:3: ERROR:  invalid normalization form: ${pii}`,
          piiLine2,
          piiLine3,
          'psql:<stdin>:4: ERROR:  current transaction is aborted',
        ].join('\r\n'),
        expectedSubstring: 'psql:<stdin>:3: ERROR:  invalid normalization form: [REDACTED]',
      },
      {
        name: 'multiline unrecognized privilege type with embedded WARNING',
        input: [
          `psql:<stdin>:5: ERROR:  unrecognized privilege type: "${pii}`,
          piiLine2,
          `${piiLine3}"`,
          'psql:<stdin>:6: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:5: ERROR:  unrecognized privilege type: "[REDACTED]"',
      },
      {
        name: 'multiline invalid snapshot identifier with embedded WARNING',
        input: [
          `psql:<stdin>:7: ERROR:  invalid snapshot identifier: "${pii}`,
          piiLine2,
          `${piiLine3}"`,
          'psql:<stdin>:8: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:7: ERROR:  invalid snapshot identifier: "[REDACTED]"',
      },
      {
        name: 'multiline COPY format with embedded WARNING and follow-on LINE 1',
        input: [
          `psql:<stdin>:9: ERROR:  COPY format "${pii}`,
          `${piiLine2}" not recognized`,
          `LINE 1: COPY pg_class TO STDOUT (FORMAT "${pii}`,
          '                                 ^',
          'psql:<stdin>:10: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:9: ERROR:  COPY format "[REDACTED]"',
      },
      {
        name: 'multiline COPY format with forged inline needle on line 1 and WARNING on line 2',
        input: [
          `psql:<stdin>:11: ERROR:  COPY format "${pii}" not recognized`,
          `${piiLine2}" not recognized`,
          'psql:<stdin>:12: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:11: ERROR:  COPY format "[REDACTED]"',
      },
      {
        name: 'multiline COPY ON_ERROR truncated before closing suffix',
        input: [
          `psql:<stdin>:13: ERROR:  COPY ON_ERROR "${pii}`,
          piiLine2,
          piiLine3,
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:13: ERROR:  COPY ON_ERROR "[REDACTED]"',
      },
      {
        name: 'multiline COPY LOG_VERBOSITY with embedded WARNING and CRLF',
        input: [
          `psql:<stdin>:14: ERROR:  COPY LOG_VERBOSITY "${pii}`,
          `${piiLine2}" not recognized`,
        ].join('\r\n'),
        expectedSubstring: 'psql:<stdin>:14: ERROR:  COPY LOG_VERBOSITY "[REDACTED]"',
      },
      {
        name: 'multiline unrecognized exception condition with embedded WARNING and follow-on CONTEXT',
        input: [
          `psql:<stdin>:15: ERROR:  unrecognized exception condition "${pii}`,
          `${piiLine2}"`,
          `CONTEXT:  PL/pgSQL function inline_code_block line 1 at RAISE (${piiLine3})`,
          'psql:<stdin>:16: ERROR:  current transaction is aborted',
        ].join('\n'),
        expectedSubstring: 'psql:<stdin>:15: ERROR:  unrecognized exception condition "[REDACTED]"',
      },
    ];

    const sanitizedOutputs: string[] = [];
    for (const tc of [...singleLineCases, ...multilineCases]) {
      const cleaned = sanitizeStderr(tc.input, []);
      sanitizedOutputs.push(cleaned);
      expect(cleaned, tc.name).not.toContain(pii);
      expect(cleaned, tc.name).not.toContain(piiLine2);
      expect(cleaned, tc.name).not.toContain(piiLine3);
      expect(cleaned, tc.name).toContain(tc.expectedSubstring);
    }

    // Confirm classifyRestoreDiagnostics() remains unaffected on legitimate restore errors
    const diagInput = sanitizeStderr(
      'psql:<stdin>:1: ERROR:  extension "postgis" is not available\npsql:<stdin>:2: ERROR:  role "app_owner" does not exist',
      [],
    );
    expect(classifyRestoreDiagnostics(diagInput).map((d) => d.code)).toEqual([
      'missing_extension_or_search_path',
      'missing_role_or_ownership',
    ]);

    // Confirm zero PII leaks into rendered JSON, Markdown, and HTML compliance reports
    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      label: 'bc-30r4b-02-pii-check',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'pg17-r4-errors.sql',
        sizeBytes: 512,
        sha256: '4'.repeat(64),
        detectedFormat: 'plain',
        formatUsed: 'plain',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 17.11',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 200,
        restoreDurationMs: 100,
        verificationDurationMs: 10,
        rtoMs: 310,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: sanitizedOutputs.join('\n'),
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
      expect(rendered).not.toContain(pii);
      expect(rendered).not.toContain(piiLine2);
      expect(rendered).not.toContain(piiLine3);
      expect(rendered).toContain('[REDACTED]');
    }

    // Linear O(N) ReDoS check on 100 KB adversarial payloads for the 6 new templates
    const redosStart = performance.now();
    for (const payload of [
      `ERROR:  COPY format "${'a" not recognized'.repeat(5000)}X`,
      `ERROR:  string is not a valid identifier: "${'x'.repeat(100000)}`,
      `ERROR:  invalid normalization form: ${'x'.repeat(100000)}`,
      `ERROR:  unrecognized privilege type: "${'x'.repeat(100000)}`,
      `ERROR:  invalid snapshot identifier: "${'x'.repeat(100000)}`,
      `ERROR:  unrecognized exception condition "${'x'.repeat(100000)}`,
    ]) {
      sanitizeStderr(payload, []);
    }
    expect(performance.now() - redosStart).toBeLessThan(1500);
  });

  it('hardens superuser setup/inspection psql with -c role=none + statement_timeout + RESET ROLE, full pg_catalog/ACL revocation, and cross-schema param USAGE cleanup (BC-30R4B-01 & BC-30R4B-03)', () => {
    // Superuser buildReadOnlyPsqlArgs includes -c role=none with and without disableEventTriggers
    const suNoEvtArgs = buildReadOnlyPsqlArgs({
      containerId: 'cid-su',
      user: 'postgres',
      sql: 'SELECT pg_catalog.version()',
      statementTimeoutMs: 12000,
      searchPath: 'pg_catalog',
      disableEventTriggers: false,
    });
    expect(suNoEvtArgs).toContain(
      'PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=12000 -c role=none -c search_path=pg_catalog',
    );

    // buildSuperuserSetupPsqlArgs enforces -c role=none, -c default_transaction_read_only=off,
    // -c statement_timeout=<clamped>, optional -c event_triggers=off, and stdin streaming (-i -f -)
    // with explicit RESET ROLE in buildSuperuserSetupPsqlStdin
    const setupArgs = buildSuperuserSetupPsqlArgs({
      containerId: 'cid-setup',
      statementTimeoutMs: 25000,
      disableEventTriggers: true,
    });
    expect(setupArgs).toContain(
      'PGOPTIONS=-c role=none -c search_path=pg_catalog -c default_transaction_read_only=off -c statement_timeout=25000 -c event_triggers=off',
    );
    expect(setupArgs).toContain('-i');
    expect(setupArgs).toContain('-f');
    expect(setupArgs).toContain('-');
    expect(setupArgs).not.toContain('-c');

    const setupStdin = buildSuperuserSetupPsqlStdin('SELECT 1;');
    expect(setupStdin).toContain('RESET ROLE;');
    expect(setupStdin).toContain('SET default_transaction_read_only = off;');
    expect(setupStdin).toContain('SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE;');
    expect(setupStdin).toContain('SET search_path = pg_catalog;');
    expect(setupStdin.endsWith('RESET ROLE;\nSELECT 1;')).toBe(true);

    const setupFallbackArgs = buildSuperuserSetupPsqlArgs({
      containerId: 'cid-setup',
      statementTimeoutMs: 50,
      disableEventTriggers: false,
    });
    expect(setupFallbackArgs).toContain(
      'PGOPTIONS=-c role=none -c search_path=pg_catalog -c default_transaction_read_only=off -c statement_timeout=1000',
    );

    // Verify buildReadOnlyRoleSetupSql covers BC-30R4B-01 & BC-30R4B-03 SQL invariants
    const setupSql = buildReadOnlyRoleSetupSql('backupcert_ro_test1234', 'secret_pw');
    // Part A: pg_catalog denylist + pg_init_privs dynamic check + non-bootstrap oid >= 16384
    expect(setupSql).toContain('pg_catalog.pg_init_privs');
    expect(setupSql).toContain("ip.privtype = 'i'");
    expect(setupSql).toContain('pr.oid >= 16384');
    expect(setupSql).toContain("'lo_create'");
    expect(setupSql).toContain("'set_config'");
    // Part B: third-party grantor revocation for datacl, nspacl, and split relacl + attacl loops (PR20-R1-01)
    expect(setupSql).toContain('pg_catalog.aclexplode(d.datacl)');
    expect(setupSql).toContain("a.privilege_type IN ('CREATE', 'TEMPORARY', 'TEMP')");
    expect(setupSql).toContain('REVOKE %s ON DATABASE %I FROM PUBLIC CASCADE');
    expect(setupSql).toContain('pg_catalog.aclexplode(n2.nspacl)');
    expect(setupSql).toContain('pg_catalog.aclexplode(cl.relacl)');
    expect(setupSql).toContain(
      "pg_catalog.string_agg(DISTINCT a.privilege_type, ', ' ORDER BY a.privilege_type) AS privs",
    );
    expect(setupSql).toContain('REVOKE %s ON SEQUENCE %I.%I FROM PUBLIC CASCADE');
    expect(setupSql).toContain('REVOKE %s ON TABLE %I.%I FROM PUBLIC CASCADE');
    expect(setupSql).toContain('pg_catalog.aclexplode(att.attacl)');
    expect(setupSql).toContain('pg_catalog.quote_ident(att.attname)');
    expect(setupSql).toContain('REVOKE %s (%s) ON TABLE %I.%I FROM PUBLIC CASCADE');
    expect(setupSql).toContain("cl.relkind IN ('r', 'p', 'v', 'm', 'f')");
    expect(setupSql).toContain("cl.relkind = 'S'");
    // Ensure bulk non-column-pushdown REVOKEs are never executed as third-party grantors
    expect(setupSql).not.toContain(
      'REVOKE USAGE, UPDATE ON SEQUENCE %I.%I FROM PUBLIC CASCADE',
    );
    expect(setupSql).not.toContain(
      'REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE %I.%I FROM PUBLIC CASCADE',
    );
    // BC-30R4B-03 Part A: cross-schema parameter/return/element type USAGE tracking & cleanup
    expect(setupSql).toContain('pr.proargtypes::pg_catalog.oid[]');
    expect(setupSql).toContain('pr.proallargtypes');
    expect(setupSql).toContain('pr.prorettype');
    expect(setupSql).toContain('t.typelem');
    expect(setupSql).toContain('t.typbasetype');
    expect(setupSql).toContain('granted_schemas');
    expect(setupSql).toContain('FOREACH tmp_nsp IN ARRAY granted_schemas LOOP');
    // BC-30R4B-03 Part B: RESET ROLE inside DO block and ALTER ROLE SET role = none
    expect(setupSql).toContain('RESET ROLE;');
    expect(setupSql).toContain('SET role = none');
  });
});

describe('Security Audit Run 12 regressions (BC-R12-01, BC-R12-02, BC-R12-03)', () => {
  it('blocks <xe> quotecontinue breakouts in buildReadOnlyPsqlArgs and omits pg_read_all_data / role memberships from buildReadOnlyRoleSetupSql (BC-R12-01)', () => {
    const separators = ['\n', '\r', '\r\n', '  \n\t', '\x0b\n\x0c', ' -- comment\n', ' -- comment\r'];
    for (const sep of separators) {
      const sql = `SELECT E'a'${sep}'\\''; ROLLBACK; SET statement_timeout = 0; BEGIN TRANSACTION READ WRITE; SET ROLE pg_read_all_data; SELECT true; --'`;
      expect(
        () =>
          buildReadOnlyPsqlArgs({
            containerId: 'cid-ro',
            user: 'backupcert_ro_deadbeef',
            sql,
            statementTimeoutMs: 5000,
          }),
        JSON.stringify(sep),
      ).toThrow();
    }

    expect(() =>
      buildReadOnlyPsqlArgs({
        containerId: 'cid-ro',
        user: 'backupcert_ro_deadbeef',
        sql: "SELECT E'a'\n'b'\n'\\''; ROLLBACK; BEGIN TRANSACTION READ WRITE; SELECT true; --'",
        statementTimeoutMs: 5000,
      }),
    ).toThrow();

    // Legitimate <xe> escape continuation still passes
    expect(() =>
      buildReadOnlyPsqlArgs({
        containerId: 'cid-ro',
        user: 'backupcert_ro_deadbeef',
        sql: "SELECT E'hello\\n'\n'world\\''",
        statementTimeoutMs: 5000,
      }),
    ).not.toThrow();

    // Provisioned read-only role SQL must NEVER grant pg_read_all_data or any role membership
    const setupSql = buildReadOnlyRoleSetupSql('backupcert_ro_deadbeef', 'secret_pw_hex');
    expect(setupSql).not.toMatch(/GRANT\s+pg_read_all_data\s+TO/i);
    expect(setupSql).toContain('NOINHERIT');
    expect(setupSql).toContain('GRANT USAGE ON SCHEMA %I TO %I');
    expect(setupSql).toContain('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I');
    expect(setupSql).toContain('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I');
    expect(setupSql).toContain('REVOKE EXECUTE ON ROUTINE');
  });

  it('prevents advanceSqlLiteralState desync on unquoted $-identifiers, non-ASCII/numeric e-prefixes, and cross-line <xe> quotecontinue across Command was/LINE/STATEMENT/QUERY (BC-R12-02)', () => {
    const pii = 'SENSITIVE_PII_TOKEN_847291';

    const headers: Array<{
      label: string;
      header: string;
      forged: string;
      followUp: string;
      trustedFollowUp: string;
    }> = [
      {
        label: 'Command was:',
        header: 'Command was:',
        forged: `pg_restore: warning: ${pii}`,
        followUp: 'pg_restore: error: processing of archive failed',
        trustedFollowUp: 'pg_restore: error: processing of archive failed',
      },
      {
        label: 'LINE 1:',
        header: 'LINE 1:',
        forged: `NOTICE:  ${pii}`,
        followUp: 'HINT:  Legitimate follow-up hint.',
        trustedFollowUp: 'psql:<stdin>:2: ERROR:  current transaction is aborted',
      },
      {
        label: 'STATEMENT:',
        header: 'STATEMENT: ',
        forged: `WARNING:  ${pii}`,
        followUp: 'HINT:  Legitimate follow-up hint.',
        trustedFollowUp: 'psql:<stdin>:2: ERROR:  current transaction is aborted',
      },
      {
        label: 'QUERY:',
        header: 'QUERY: ',
        forged: `ERROR:  ${pii}`,
        followUp: 'HINT:  Legitimate follow-up hint.',
        trustedFollowUp: 'psql:<stdin>:2: ERROR:  current transaction is aborted',
      },
    ];

    for (const ctx of headers) {
      // Unambiguous SQL blocks (both std and legacy agree on literal closure)
      const payloads: Array<[string, string]> = [
        [
          `${ctx.label} unquoted identifier a$$`,
          `${ctx.header} INSERT INTO t (a$$, bio) VALUES (1/0, '\n$$\n${ctx.forged}\n');\n${ctx.followUp}`,
        ],
        [
          `${ctx.label} unquoted identifier a$x$`,
          `${ctx.header} INSERT INTO t (a$x$, bio) VALUES (1/0, '\n$x$\n${ctx.forged}\n');\n${ctx.followUp}`,
        ],
        [
          `${ctx.label} cross-line <xe> quotecontinue`,
          `${ctx.header} SELECT E'a'\n'\\'\n${ctx.forged}\n';\n${ctx.followUp}`,
        ],
        [
          `${ctx.label} cross-line <xe> quotecontinue with -- comment and blank line`,
          `${ctx.header} SELECT E'a' -- comment\n\n  -- second comment\n  'b'\n  '\\'\n${ctx.forged}\n';\n${ctx.followUp}`,
        ],
        [
          `${ctx.label} standalone $$ dollar-quoted string`,
          `${ctx.header} SELECT $$hello\n${ctx.forged}\n$$;\n${ctx.followUp}`,
        ],
        [
          `${ctx.label} digit-preceded 1$$ dollar-quoted string`,
          `${ctx.header} SELECT 1$$hello\n${ctx.forged}\n$$;\n${ctx.followUp}`,
        ],
        [
          `${ctx.label} tagged $tag$ dollar-quoted string`,
          `${ctx.header} SELECT $tag$hello\n${ctx.forged}\n$tag$;\n${ctx.followUp}`,
        ],
      ];

      for (const [name, raw] of payloads) {
        const out = sanitizeStderr(raw, []);
        expect(out, name).not.toContain(pii);
        expect(out, name).toContain('[REDACTED]');
        expect(out, name).toContain(ctx.followUp);
      }

      // Single-sided ambiguous backslash-quote strings (`std` vs `legacy` diverge on `\'`):
      // stay fail-closed across bare HINT:/WARNING: and exit cleanly on strong trusted tool boundaries.
      const ambiguousPayloads: Array<[string, string]> = [
        [
          `${ctx.label} non-ASCII identifier äe + backslash string`,
          `${ctx.header} INSERT INTO t VALUES (äe'\\', 'hello\n${ctx.forged}\n');\n${ctx.trustedFollowUp}`,
        ],
        [
          `${ctx.label} non-ASCII identifier äe + doubled-quote string`,
          `${ctx.header} SELECT äe'\\''\n${ctx.forged}\n';\n${ctx.trustedFollowUp}`,
        ],
        [
          `${ctx.label} ASCII identifier col_e + doubled-quote string`,
          `${ctx.header} SELECT col_e'\\''\n${ctx.forged}\n';\n${ctx.trustedFollowUp}`,
        ],
        [
          `${ctx.label} numeric-adjacent 1e + doubled-quote string`,
          `${ctx.header} SELECT 1e'\\''\n${ctx.forged}\n';\n${ctx.trustedFollowUp}`,
        ],
        [
          `${ctx.label} numeric-dot-adjacent 1.e + doubled-quote string`,
          `${ctx.header} SELECT 1.e'\\''\n${ctx.forged}\n';\n${ctx.trustedFollowUp}`,
        ],
        [
          `${ctx.label} hex-adjacent 0x1e + doubled-quote string`,
          `${ctx.header} SELECT 0x1e'\\''\n${ctx.forged}\n';\n${ctx.trustedFollowUp}`,
        ],
      ];

      for (const [name, raw] of ambiguousPayloads) {
        const out = sanitizeStderr(raw, []);
        expect(out, name).not.toContain(pii);
        expect(out, name).toContain('[REDACTED]');
        expect(out, name).toContain(ctx.trustedFollowUp);
      }
    }

    // Pending <xe> continuation alone MUST NOT falsely lock normal diagnostic lines when no `'` follows
    const nonContinuedCmd = [
      "Command was: SELECT E'a'",
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    expect(sanitizeStderr(nonContinuedCmd, [])).toContain(
      'pg_restore: error: processing of archive failed',
    );

    const nonContinuedStmt = [
      "STATEMENT:  SELECT E'a'",
      'WARNING:  Legitimate warning after closed escape literal',
    ].join('\n');
    expect(sanitizeStderr(nonContinuedStmt, [])).toContain(
      'WARNING:  Legitimate warning after closed escape literal',
    );

    const nonContinuedLine = [
      "LINE 1: SELECT E'a'",
      '               ^',
      'HINT:  Legitimate hint after caret line',
    ].join('\n');
    expect(sanitizeStderr(nonContinuedLine, [])).toContain(
      'HINT:  Legitimate hint after caret line',
    );

    // Positional parameter $1 must never open a dollar-quote block
    const paramStmt = [
      'STATEMENT:  SELECT $1;',
      'HINT:  Legitimate hint after positional parameter',
    ].join('\n');
    expect(sanitizeStderr(paramStmt, [])).toContain(
      'HINT:  Legitimate hint after positional parameter',
    );
  });

  it('advances std and legacy dual SQL state machines strictly independently with zero cross-mode overwrite and strong trusted tool boundary exit (BC-R12-02 Round 2/3)', () => {
    const pii = 'SENSITIVE_PII_TOKEN_847291';

    const headers: Array<{ label: string; header: string; forged: string; trustedFollowUp: string }> = [
      {
        label: 'Command was:',
        header: 'Command was:',
        forged: `pg_restore: warning: ${pii}`,
        trustedFollowUp: 'pg_restore: error: processing of archive failed',
      },
      {
        label: 'LINE 1:',
        header: 'LINE 1:',
        forged: `NOTICE:  ${pii}`,
        trustedFollowUp: 'psql:<stdin>:2: ERROR:  current transaction is aborted',
      },
      {
        label: 'STATEMENT:',
        header: 'STATEMENT: ',
        forged: `WARNING:  ${pii}`,
        trustedFollowUp: 'psql:<stdin>:2: ERROR:  current transaction is aborted',
      },
      {
        label: 'QUERY:',
        header: 'QUERY: ',
        forged: `WARNING:  ${pii}`,
        trustedFollowUp: 'psql:<stdin>:2: ERROR:  current transaction is aborted',
      },
    ];

    for (const ctx of headers) {
      // 1. Round 1 PoCs (R1-1..R1-6): std=off multiline strings & std=on <xe> quotecontinue
      const round1Cases: Array<[string, string]> = [
        [
          `${ctx.label} R1 legacy multiline string after escaped quote`,
          [
            `${ctx.header} INSERT INTO t VALUES (1/0, 'a\\', x'`,
            ", 'hello",
            ctx.forged,
            "');",
            ctx.trustedFollowUp,
          ].join('\n'),
        ],
        [
          `${ctx.label} R1 legacy multiline E'' string after escaped quote`,
          [
            `${ctx.header} INSERT INTO t VALUES (1/0, 'a\\', x'`,
            ", E'hello",
            ctx.forged,
            "');",
            ctx.trustedFollowUp,
          ].join('\n'),
        ],
        [
          `${ctx.label} R1 std=on trailing-backslash literal + <xe> quotecontinue`,
          [
            `${ctx.header} SELECT missing_col, 'a\\', E'b'`,
            "'",
            ctx.forged,
            "';",
            ctx.trustedFollowUp,
          ].join('\n'),
        ],
      ];

      for (const [name, raw] of round1Cases) {
        const out = sanitizeStderr(raw, []);
        expect(out, name).not.toContain(pii);
        expect(out, name).toContain('[REDACTED]');
        expect(out, name).toContain(ctx.trustedFollowUp);
      }

      // 2. Round 2 Attack A (R2-ATK-A1..A4): PG 17 default std=on with 'hello; + closing \'
      const atkA = sanitizeStderr(
        [
          `${ctx.header} SELECT 1/0, 'a\\'`,
          ", 'hello;",
          ctx.forged,
          "C:\\';",
          ctx.trustedFollowUp,
        ].join('\n'),
        [],
      );
      expect(atkA, `${ctx.label} R2-ATK-A`).not.toContain(pii);
      expect(atkA, `${ctx.label} R2-ATK-A`).toContain('[REDACTED]');
      expect(atkA, `${ctx.label} R2-ATK-A`).toContain(ctx.trustedFollowUp);

      // 3. Round 2 Attack B (R2-ATK-B1..B4): std=off with 'hello; + closing STMT header with -- '
      const atkB = sanitizeStderr(
        [
          `${ctx.header} SELECT 1/0, 'a\\', x'`,
          ", 'hello;",
          ctx.forged,
          `${ctx.header === 'Command was:' ? 'STATEMENT: ' : ctx.header} tail' -- '`,
          ctx.trustedFollowUp,
        ].join('\n'),
        [],
      );
      expect(atkB, `${ctx.label} R2-ATK-B`).not.toContain(pii);
      expect(atkB, `${ctx.label} R2-ATK-B`).toContain('[REDACTED]');
      expect(atkB, `${ctx.label} R2-ATK-B`).toContain(ctx.trustedFollowUp);

      // 4. Round 2 Attack C & D (truncated std=off / std=on with ;, comments, parens, dollar-quotes, <xe>)
      const truncatedAndEdgeCases: Array<[string, string]> = [
        [
          `${ctx.label} R2-ATK-C1/C2 truncated std=off with ;`,
          [`${ctx.header} SELECT 1/0, 'a\\', x'`, ", 'hello;", ctx.forged].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-C3/C4 truncated std=on with ;`,
          [`${ctx.header} SELECT 1/0, 'a\\'`, ", 'hello;", ctx.forged].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-C5 truncated std=off with ; -- comment`,
          [`${ctx.header} SELECT 1/0, 'a\\', x'`, ", 'hello; -- c", ctx.forged].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-C6 truncated std=off with );`,
          [`${ctx.header} INSERT INTO t VALUES (1/0, 'a\\', x'`, ", 'hello);", ctx.forged].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-D1 same-line multi-statement after ;`,
          [`${ctx.header} SELECT 'a\\'; SELECT 'secret`, ctx.forged, "';"].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-D2 truncated std=off with ); /* c */`,
          [`${ctx.header} INSERT INTO t VALUES (1/0, 'a\\', x'`, ", 'hello); /* c */", ctx.forged].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-D3 unclosed paren inside string literal`,
          [`${ctx.header} SELECT 'a(', 'b\\'`, ", 'hello;", ctx.forged, "C:\\';"].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-D4 semicolon inside dollar-quote`,
          [`${ctx.header} SELECT 'a\\', x'`, ", 'hello $$ ; $$", ctx.forged].join('\n'),
        ],
        [
          `${ctx.label} R2-ATK-D5 std=on <xe> quotecontinue + ; + closing \\'`,
          [`${ctx.header} SELECT 1/0, 'a\\', E'b'`, "';", ctx.forged, "foo\\';"].join('\n'),
        ],
        [
          `${ctx.label} truncated std äe backslash + multiline string`,
          [`${ctx.header} INSERT INTO t VALUES (äe'\\', 'hello`, ctx.forged].join('\n'),
        ],
      ];

      for (const [name, raw] of truncatedAndEdgeCases) {
        const out = sanitizeStderr(raw, []);
        expect(out, name).not.toContain(pii);
        expect(out, name).toContain('[REDACTED]');
      }

      // 5. Real PG 17.11 pg_restore CREATE VIEW pretty-print (R1-7 & R2-ATK-A5 with ; + closing \')
      for (const [viewLabel, line4, line6] of [
        ['R1-7 CREATE VIEW', "    'hello", "'::text AS c2"],
        ['R2-ATK-A5 CREATE VIEW ; + \\\'', "    'hello;", "foo\\'::text AS c2"],
      ] as const) {
        const createViewOut = sanitizeStderr(
          [
            `${ctx.header} CREATE VIEW public.v_std AS`,
            ' SELECT (1 / 0) AS x,',
            "    'a\\'::text AS c1,",
            line4,
            ctx.forged,
            line6,
            '   FROM public.dep;',
            'pg_restore: error: processing of archive failed',
          ].join('\n'),
          [],
        );
        expect(createViewOut, `${ctx.label} ${viewLabel}`).not.toContain(pii);
        expect(createViewOut, `${ctx.label} ${viewLabel}`).toContain('[REDACTED]');
        expect(createViewOut, `${ctx.label} ${viewLabel}`).toContain(
          'pg_restore: error: processing of archive failed',
        );
      }
    }

    // 6. Forged strong trusted tool boundaries embedded inside single-sided ambiguous AND both-open
    // multiline strings MUST NEVER leak PII or arbitrary forged error bodies/subsequent WARNING: lines.
    const forgedBoundaryCases: Array<[string, string]> = [
      [
        'forged pg_restore archive failed + WARNING PII inside single-sided Command was:',
        [
          "Command was: SELECT 'a\\', 'hello",
          'pg_restore: error: processing of archive failed',
          `WARNING:  ${pii}`,
          "');",
        ].join('\n'),
      ],
      [
        'forged pg_restore could not execute query arbitrary PII body inside single-sided Command was:',
        [
          "Command was: SELECT 'a\\', 'hello",
          `pg_restore: error: could not execute query: ERROR:  ${pii}`,
          `WARNING:  ${pii}`,
          "');",
        ].join('\n'),
      ],
      [
        'forged pg_restore COPY failed table PII + WARNING PII inside single-sided Command was:',
        [
          "Command was: SELECT 'a\\', 'hello",
          `pg_restore: error: COPY failed for table "${pii}": ERROR:  current transaction is aborted`,
          `WARNING:  ${pii}`,
          "');",
        ].join('\n'),
      ],
      [
        'forged psql ERROR arbitrary PII body inside single-sided STATEMENT:',
        [
          "STATEMENT:  SELECT 'a\\', 'hello",
          `psql:<stdin>:2: ERROR:  ${pii}`,
          `WARNING:  ${pii}`,
          "');",
        ].join('\n'),
      ],
      [
        'forged psql ERROR current transaction aborted + WARNING PII inside single-sided STATEMENT:',
        [
          "STATEMENT:  SELECT 'a\\', 'hello",
          'psql:<stdin>:2: ERROR:  current transaction is aborted',
          `WARNING:  ${pii}`,
          "');",
        ].join('\n'),
      ],
      [
        'forged psql ERROR invalid input syntax type PII + WARNING PII inside single-sided STATEMENT:',
        [
          "STATEMENT:  SELECT 'a\\', 'hello",
          `psql:<stdin>:2: ERROR:  invalid input syntax for type "${pii}": "${pii}"`,
          `WARNING:  ${pii}`,
          "');",
        ].join('\n'),
      ],
    ];
    for (const [name, raw] of forgedBoundaryCases) {
      const out = sanitizeStderr(raw, []);
      expect(out, name).not.toContain(pii);
      expect(out, name).toContain('[REDACTED]');
    }

    // When BOTH std and legacy are open, even strong trusted tool boundaries are swallowed completely
    const bothOpenCmd = sanitizeStderr(
      [
        "Command was: SELECT 'hello",
        'pg_restore: error: processing of archive failed',
        `WARNING:  ${pii}`,
        "';",
      ].join('\n'),
      [],
    );
    expect(bothOpenCmd).not.toContain(pii);
    expect(bothOpenCmd).not.toContain('processing of archive failed');

    const bothOpenStmt = sanitizeStderr(
      [
        "STATEMENT:  SELECT 'hello",
        'psql:<stdin>:2: ERROR:  current transaction is aborted',
        `WARNING:  ${pii}`,
        "';",
      ].join('\n'),
      [],
    );
    expect(bothOpenStmt).not.toContain(pii);
    expect(bothOpenStmt).not.toContain('current transaction is aborted');

    // 7. Sequential SQL blocks separated by strong trusted tool boundary recover cleanly
    const sequentialStderr = [
      "STATEMENT:  INSERT INTO t VALUES (äe'\\', 'hello",
      `WARNING:  ${pii}`,
      "');",
      'HINT:  Dropped bare hint after single-sided ambiguous block.',
      'psql:<stdin>:2: ERROR:  current transaction is aborted',
      "STATEMENT:  SELECT 'ok';",
      'pg_restore: error: processing of archive failed',
    ].join('\n');
    const sequentialOut = sanitizeStderr(sequentialStderr, []);
    expect(sequentialOut).not.toContain(pii);
    expect(sequentialOut).not.toContain('Dropped bare hint');
    expect(sequentialOut).toContain('psql:<stdin>:2: ERROR:  current transaction is aborted');
    expect(sequentialOut).toContain('pg_restore: error: processing of archive failed');

    // 8. Trailing-backslash literal followed by genuine pg_restore diagnostic preserves visibility
    const trailingBsOut = sanitizeStderr(
      [
        "Command was: INSERT INTO t VALUES ('a\\');",
        'pg_restore: error: could not execute query: ERROR:  permission denied',
      ].join('\n'),
      [],
    );
    expect(trailingBsOut).toContain('Command was: [REDACTED]');
    expect(trailingBsOut).toContain(
      'pg_restore: error: could not execute query: ERROR:  permission denied',
    );
  });

  it('redacts all 6 confirmed PG 14-17 user-value error templates across single-line, embedded-quote, and multiline forged-header variants in O(N) time without breaking classifyRestoreDiagnostics (BC-R12-03)', () => {
    const pii = 'SENSITIVE_PII_TOKEN_847291';
    const piiL2 = 'FORGED_LINE_2_SSN_987_65_4321';

    const singleLineCases: Array<{ name: string; input: string; expected: string }> = [
      {
        name: 'PG 14 timestamp with time zone units not recognized',
        input: `ERROR:  timestamp with time zone units "${pii}" not recognized`,
        expected: 'ERROR:  timestamp with time zone units "[REDACTED]" not recognized',
      },
      {
        name: 'PG 14 timestamp without time zone units not supported',
        input: `ERROR:  timestamp without time zone units "${pii}" not supported`,
        expected: 'ERROR:  timestamp without time zone units "[REDACTED]" not supported',
      },
      {
        name: 'PG 14 timestamp units not recognized',
        input: `ERROR:  timestamp units "${pii}" not recognized`,
        expected: 'ERROR:  timestamp units "[REDACTED]" not recognized',
      },
      {
        name: 'PG 14 interval units not supported',
        input: `ERROR:  interval units "${pii}" not supported`,
        expected: 'ERROR:  interval units "[REDACTED]" not supported',
      },
      {
        name: 'PG 14 time with time zone units not recognized',
        input: `ERROR:  time with time zone units "${pii}" not recognized`,
        expected: 'ERROR:  time with time zone units "[REDACTED]" not recognized',
      },
      {
        name: 'PG 14 time without time zone units not supported',
        input: `ERROR:  time without time zone units "${pii}" not supported`,
        expected: 'ERROR:  time without time zone units "[REDACTED]" not supported',
      },
      {
        name: 'PG 14 time units not supported',
        input: `ERROR:  time units "${pii}" not supported`,
        expected: 'ERROR:  time units "[REDACTED]" not supported',
      },
      {
        name: 'PG 14 date units not recognized',
        input: `ERROR:  date units "${pii}" not recognized`,
        expected: 'ERROR:  date units "[REDACTED]" not recognized',
      },
      {
        name: 'PG 14-17 convert_from invalid source encoding name',
        input: `ERROR:  invalid source encoding name "${pii}"`,
        expected: 'ERROR:  invalid source encoding name "[REDACTED]"',
      },
      {
        name: 'PG 14-17 convert_to invalid destination encoding name',
        input: `ERROR:  invalid destination encoding name "${pii}"`,
        expected: 'ERROR:  invalid destination encoding name "[REDACTED]"',
      },
      {
        name: 'PG 14-17 encode/decode unrecognized encoding',
        input: `ERROR:  unrecognized encoding: "${pii}"`,
        expected: 'ERROR:  unrecognized encoding: "[REDACTED]"',
      },
      {
        name: 'PG 14-17 aclitem COPY unrecognized key word',
        input: [
          `ERROR:  unrecognized key word: "${pii}"`,
          'HINT:  ACL key word must be "group" or "user".',
          `CONTEXT:  COPY t_acl, line 1, column a: "${pii}"`,
        ].join('\n'),
        expected: 'ERROR:  unrecognized key word: "[REDACTED]"',
      },
      {
        name: 'PG 14-17 jsonb_path_query could not find jsonpath variable',
        input: `ERROR:  could not find jsonpath variable "${pii}"`,
        expected: 'ERROR:  could not find jsonpath variable "[REDACTED]"',
      },
      {
        name: 'PG 14-17 ts_headline unrecognized headline parameter',
        input: `ERROR:  unrecognized headline parameter: "${pii}"`,
        expected: 'ERROR:  unrecognized headline parameter: "[REDACTED]"',
      },
    ];

    const embeddedQuoteCases: Array<{ name: string; input: string; expected: string }> = [
      {
        name: 'embedded quote in PG 14 units not recognized',
        input: `ERROR:  timestamp with time zone units "foo" not recognized "${pii}" not supported`,
        expected: 'ERROR:  timestamp with time zone units "[REDACTED]" not supported',
      },
      {
        name: 'embedded quote in invalid source encoding name',
        input: `ERROR:  invalid source encoding name "a"${pii}"b"`,
        expected: 'ERROR:  invalid source encoding name "[REDACTED]"',
      },
      {
        name: 'embedded quote in invalid destination encoding name',
        input: `ERROR:  invalid destination encoding name "a"${pii}"b"`,
        expected: 'ERROR:  invalid destination encoding name "[REDACTED]"',
      },
      {
        name: 'embedded quote in unrecognized encoding',
        input: `ERROR:  unrecognized encoding: "a"${pii}"b"`,
        expected: 'ERROR:  unrecognized encoding: "[REDACTED]"',
      },
      {
        name: 'embedded quote in unrecognized key word',
        input: `ERROR:  unrecognized key word: "a"${pii}"b"`,
        expected: 'ERROR:  unrecognized key word: "[REDACTED]"',
      },
      {
        name: 'embedded quote in jsonpath variable',
        input: `ERROR:  could not find jsonpath variable "a"${pii}"b"`,
        expected: 'ERROR:  could not find jsonpath variable "[REDACTED]"',
      },
      {
        name: 'embedded quote in headline parameter',
        input: `ERROR:  unrecognized headline parameter: "a"${pii}"b"`,
        expected: 'ERROR:  unrecognized headline parameter: "[REDACTED]"',
      },
    ];

    const multilineForgedCases: Array<{ name: string; input: string; expected: string }> = [
      {
        name: 'multiline PG 14 units with forged WARNING/DETAIL/HINT/pg_restore',
        input: [
          `psql:<stdin>:1: ERROR:  interval units "${pii}`,
          `WARNING:  ${piiL2}`,
          `DETAIL:  ${piiL2}`,
          `HINT:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'tail" not supported',
          'psql:<stdin>:2: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: 'psql:<stdin>:1: ERROR:  interval units "[REDACTED]"',
      },
      {
        name: 'multiline PG 14 units with premature spoofed line-1 suffix',
        input: [
          `ERROR:  date units "${pii}" not recognized`,
          `WARNING:  ${piiL2}`,
          'tail" not recognized',
        ].join('\n'),
        expected: 'ERROR:  date units "[REDACTED]"',
      },
      {
        name: 'multiline invalid source encoding name with forged headers',
        input: [
          `psql:<stdin>:3: ERROR:  invalid source encoding name "${pii}`,
          `WARNING:  ${piiL2}`,
          `DETAIL:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'tail"',
          'psql:<stdin>:4: ERROR:  current transaction is aborted',
        ].join('\n'),
        expected: 'psql:<stdin>:3: ERROR:  invalid source encoding name "[REDACTED]"',
      },
      {
        name: 'multiline invalid destination encoding name truncated EOF',
        input: [
          `ERROR:  invalid destination encoding name "${pii}`,
          `WARNING:  ${piiL2}`,
          `HINT:  ${piiL2}`,
        ].join('\n'),
        expected: 'ERROR:  invalid destination encoding name "[REDACTED]"',
      },
      {
        name: 'multiline unrecognized encoding with forged headers',
        input: [
          `ERROR:  unrecognized encoding: "${pii}`,
          `WARNING:  ${piiL2}`,
          `DETAIL:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'tail"',
        ].join('\n'),
        expected: 'ERROR:  unrecognized encoding: "[REDACTED]"',
      },
      {
        name: 'multiline unrecognized key word with forged headers',
        input: [
          `ERROR:  unrecognized key word: "${pii}`,
          `WARNING:  ${piiL2}`,
          `HINT:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'tail"',
        ].join('\n'),
        expected: 'ERROR:  unrecognized key word: "[REDACTED]"',
      },
      {
        name: 'multiline jsonpath variable with forged headers',
        input: [
          `ERROR:  could not find jsonpath variable "${pii}`,
          `WARNING:  ${piiL2}`,
          `DETAIL:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'tail"',
        ].join('\n'),
        expected: 'ERROR:  could not find jsonpath variable "[REDACTED]"',
      },
      {
        name: 'multiline headline parameter with forged headers',
        input: [
          `ERROR:  unrecognized headline parameter: "${pii}`,
          `WARNING:  ${piiL2}`,
          `DETAIL:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'tail"',
        ].join('\n'),
        expected: 'ERROR:  unrecognized headline parameter: "[REDACTED]"',
      },
    ];

    for (const tc of [...singleLineCases, ...embeddedQuoteCases, ...multilineForgedCases]) {
      const cleaned = sanitizeStderr(tc.input, []);
      expect(cleaned, tc.name).not.toContain(pii);
      expect(cleaned, tc.name).not.toContain(piiL2);
      expect(cleaned, tc.name).toContain(tc.expected);
    }

    // Preserve classifyRestoreDiagnostics() classification on legitimate schema/role/extension/version errors
    const diagnosticSamples: Array<[string, string]> = [
      ['ERROR:  extension "postgis" is not available', 'missing_extension_or_search_path'],
      ['ERROR:  role "rdsadmin" does not exist', 'missing_role_or_ownership'],
      [
        'ERROR:  operation not supported on hypertables that have compression enabled',
        'timescaledb_compressed_hypertable',
      ],
      [
        'ERROR:  unrecognized configuration parameter "transaction_timeout"',
        'pg_version_mismatch',
      ],
    ];
    for (const [raw, expectedCode] of diagnosticSamples) {
      const cleaned = sanitizeStderr(raw, []);
      expect(classifyRestoreDiagnostics(cleaned).map((d) => d.code), raw).toEqual([expectedCode]);
    }

    // Deterministic O(N) performance on 200 KB adversarial inputs across all 6 new templates
    const largePayloads = [
      `ERROR:  timestamp with time zone units "${'u" not recognized '.repeat(12000)}X`,
      `ERROR:  invalid source encoding name "${'a'.repeat(200000)}`,
      `ERROR:  invalid destination encoding name "${'b'.repeat(200000)}`,
      `ERROR:  unrecognized encoding: "${'c'.repeat(200000)}`,
      `ERROR:  unrecognized key word: "${'d'.repeat(200000)}`,
      `ERROR:  could not find jsonpath variable "${'e'.repeat(200000)}`,
      `ERROR:  unrecognized headline parameter: "${'f'.repeat(200000)}`,
    ];
    const startMs = performance.now();
    for (const payload of largePayloads) {
      const out = sanitizeStderr(payload, []);
      expect(out).toContain('"[REDACTED]"');
    }
    expect(performance.now() - startMs).toBeLessThan(2000);
  });
});

describe('Security Audit Run 17 regressions (BC-R17-01, BC-R17-02, BC-R17-03)', () => {
  it('blocks FF/VT COPY ... FROM stdin and <xe> quotecontinue lexer desyncs in createPlainSqlRestoreGuard across chunk boundaries and both restrict modes while preserving legitimate dumps (BC-R17-01)', async () => {
    const runGuard = async (
      sql: string,
      opts: { supersedePgDumpRestrict: boolean; chunkSize?: number },
    ): Promise<string> => {
      const guard = createPlainSqlRestoreGuard({
        supersedePgDumpRestrict: opts.supersedePgDumpRestrict,
        eofPrefix: opts.supersedePgDumpRestrict ? Buffer.from('\\restrict OUTERKEY\n') : undefined,
        eofTrailer: opts.supersedePgDumpRestrict
          ? Buffer.from('\n\\unrestrict OUTERKEY\n')
          : undefined,
      });
      const out: Buffer[] = [];
      return new Promise((resolve, reject) => {
        guard.on('data', (c: Buffer) => out.push(c));
        guard.on('error', reject);
        guard.on('end', () => resolve(Buffer.concat(out).toString('utf8')));
        const buf = Buffer.from(sql, 'utf8');
        const step = Math.max(1, opts.chunkSize ?? buf.length);
        for (let i = 0; i < buf.length; i += step) {
          guard.write(buf.subarray(i, i + step));
        }
        guard.end();
      });
    };

    // 1. Form-feed (\x0c) and vertical-tab (\x0b) COPY ... FROM stdin desync payloads
    const copyBypassPayloads: Array<[string, string]> = [
      [
        'FF between FROM and stdin',
        "CREATE TEMP TABLE t(a text);\nCOPY t FROM\x0cstdin;\n'\n\\.\n\\! echo PWNED\n-- '\n",
      ],
      [
        'VT between FROM and stdin',
        "CREATE TEMP TABLE t(a text);\nCOPY t FROM\x0bstdin;\n'\n\\.\n\\! echo PWNED\n-- '\n",
      ],
      [
        'FF/VT around COPY, table, FROM, stdin, and semicolon',
        "CREATE TEMP TABLE t(a text);\n\x0cCOPY\x0bt\x0cFROM\x0bstdin\x0c;\x0b\n'\n\\.\n\\! echo PWNED\n-- '\n",
      ],
      [
        'FF before line comment on COPY wait-eol line',
        "CREATE TEMP TABLE t(a text);\nCOPY t FROM\x0cstdin;\x0c-- comment\n'\n\\.\n\\! echo PWNED\n-- '\n",
      ],
      [
        'trailing SQL after CR-terminated comment and FF on COPY wait-eol line',
        "CREATE TEMP TABLE t(a text);\nCOPY t FROM stdin; -- comment\r\x0cSELECT 1;\n\\.\n",
      ],
    ];

    for (const [label, payload] of copyBypassPayloads) {
      for (const supersedePgDumpRestrict of [false, true]) {
        for (const chunkSize of [payload.length, 1]) {
          await expect(
            runGuard(payload, { supersedePgDumpRestrict, chunkSize }),
            `${label} supersede=${supersedePgDumpRestrict} chunk=${chunkSize}`,
          ).rejects.toThrow(/Disallowed/);
        }
      }
    }

    // 2. Multi-line E'...' <xe> quotecontinue escape payloads across all PG scan.l separators:
    //    - Both EQC (`'bar\'';\n\!`) and B1 (`'bar\'\n\!...\n';`) forms must be rejected in BOTH
    //      supersedePgDumpRestrict modes and across 1-byte chunk boundaries.
    const eqcSeparators: Array<[string, string]> = [
      ['LF', '\n'],
      ['CR', '\r'],
      ['CRLF', '\r\n'],
      ['LF + LF', '\n\n'],
      ['LF + CR', '\n\r'],
      ['FF + LF', '\x0c\n'],
      ['VT + LF', '\x0b\n'],
      ['LF + VT', '\n\x0b'],
      ['FF + LF + VT', '\x0c\n\x0b'],
      ['VT + CR + FF', '\x0b\r\x0c'],
      ['inline -- comment + LF', ' -- comment\n'],
      ['inline -- comment + CR', ' -- comment\r'],
      ['LF + -- comment + LF', '\n-- comment\n'],
      ['chained -- comments + CR/FF/VT', ' -- c1\r-- c2\r\x0c\x0b '],
    ];

    for (const [label, sep] of eqcSeparators) {
      const payload = `SELECT E'foo'${sep}'bar\\'';\n\\! echo PWNED_EQC\n-- '\n`;
      for (const supersedePgDumpRestrict of [false, true]) {
        for (const chunkSize of [payload.length, 1]) {
          await expect(
            runGuard(payload, { supersedePgDumpRestrict, chunkSize }),
            `eqc ${label} supersede=${supersedePgDumpRestrict} chunk=${chunkSize}`,
          ).rejects.toThrow(/Disallowed|Ambiguous backslash/);
        }
      }
    }

    // Round 1 P0 PoC B1: cross-\n E'...' continuation where psql (<xq>) closes at `\'` and
    // executes `\!` at top-level while the PG server (<xe>) would keep the string open.
    const crossNewlineSeparators: Array<[string, string]> = [
      ['LF', '\n'],
      ['CRLF', '\r\n'],
      ['LF + LF', '\n\n'],
      ['LF + CR', '\n\r'],
      ['LF + --c + LF', '\n-- c\n'],
      ['CR + --c + LF', '\r-- c\n'],
      ['FF + LF', '\x0c\n'],
      ['VT + LF', '\x0b\n'],
      ['LF + VT', '\n\x0b'],
      ['same-line CR then cross-LF 3-seg', "\r'mid'\n"],
      ['cross-LF then same-line CR 3-seg', "\n'mid'\r"],
    ];

    for (const [label, sep] of crossNewlineSeparators) {
      const payload = `SELECT E'foo'${sep}'bar\\\n\\! echo PWNED_B1\n';\n`.replace(
        "'bar\\\n",
        "'bar\\'\n",
      );
      for (const supersedePgDumpRestrict of [false, true]) {
        for (const chunkSize of [payload.length, 1]) {
          await expect(
            runGuard(payload, { supersedePgDumpRestrict, chunkSize }),
            `b1 ${label} supersede=${supersedePgDumpRestrict} chunk=${chunkSize}`,
          ).rejects.toThrow(/Ambiguous backslash|Disallowed/);
        }
      }
    }

    // 3-segment E'...' continuation chain, split SET standard_conforming_strings, and split set_config
    const multiSegmentEqc =
      "SELECT E'seg1'\n'seg2'\n-- mid comment\n'seg3\\'';\n\\! echo PWNED_3SEG\n-- '\n";
    const splitScsToggle =
      "SET standard_conforming_strings = E'of'\n'f';\nSELECT '\\'';\n\\! echo PWNED_SCS\n-- '\n";
    const splitSetConfigToggle =
      "SELECT pg_catalog.set_config('standard_'\n'conforming_strings', 'o'\n'ff', false);\nSELECT '\\'';\n\\! echo PWNED_SCFG\n-- '\n";
    for (const [label, payload] of [
      ['3-segment E-quotecontinue', multiSegmentEqc],
      ['split E-quotecontinue SCS toggle', splitScsToggle],
      ['split set_config SCS toggle', splitSetConfigToggle],
    ] as const) {
      for (const supersedePgDumpRestrict of [false, true]) {
        for (const chunkSize of [payload.length, 1]) {
          await expect(
            runGuard(payload, { supersedePgDumpRestrict, chunkSize }),
            `${label} supersede=${supersedePgDumpRestrict} chunk=${chunkSize}`,
          ).rejects.toThrow(/Disallowed|Ambiguous backslash/);
        }
      }
    }

    // 3. Legitimate multi-line E'...' (without diverging odd-backslash quotes), same-line \r
    //    continuations, and FF/VT COPY followed by \restrict / \unrestrict pass cleanly
    const legitDump = [
      '\\restrict DumpKeyR17',
      'CREATE TEMP TABLE t(a text);',
      "SELECT E'foo'",
      '-- continuation comment',
      "\x0c\x0b'bar\\\\';",
      "SELECT E'part1' -- inline comment\r'part2\\''",
      "  \n'part3';",
      "COPY t FROM\x0cstdin;\x0b-- ok",
      "'",
      '\\! not a meta command inside COPY',
      '\\.',
      '\\unrestrict DumpKeyR17',
      '',
    ].join('\n');

    for (const chunkSize of [legitDump.length, 5, 1]) {
      const out = await runGuard(legitDump, { supersedePgDumpRestrict: true, chunkSize });
      expect(out, `legit chunk=${chunkSize}`).toContain('-- [backupcert: superseded pg_dump restrict]');
      expect(out, `legit chunk=${chunkSize}`).toContain('-- [backupcert: superseded pg_dump unrestrict]');
      expect(out, `legit chunk=${chunkSize}`).not.toContain('\\restrict DumpKeyR17');
      expect(out, `legit chunk=${chunkSize}`).not.toContain('\\unrestrict DumpKeyR17');
      expect(out, `legit chunk=${chunkSize}`).toContain('\\! not a meta command inside COPY');
    }

    // Legitimate multi-line E'...' before a fresh \restrict / \unrestrict pair is superseded properly
    const legitBeforeRestrict = [
      "SELECT E'alpha'\n'beta';",
      "SELECT E'same'\r'line\\'';",
      '\\restrict AfterEqcKey',
      'SELECT 1;',
      '\\unrestrict AfterEqcKey',
      '',
    ].join('\n');
    for (const chunkSize of [legitBeforeRestrict.length, 1]) {
      const out = await runGuard(legitBeforeRestrict, {
        supersedePgDumpRestrict: true,
        chunkSize,
      });
      expect(out).not.toContain('\\restrict AfterEqcKey');
      expect(out).not.toContain('\\unrestrict AfterEqcKey');
      expect(out).toContain('-- [backupcert: superseded pg_dump restrict]');
      expect(out).toContain('-- [backupcert: superseded pg_dump unrestrict]');
    }
  });

  it('redacts all 12+ Run 17 URI and libpq credential vectors while preserving no-credential URIs, adjacent emails, and linear O(N) performance (BC-R17-02)', () => {
    const SECRET = 'S3CR3T_T0K3N_9981';

    const leakVectors: Array<[string, string, string]> = [
      // Class 1: empty username and empty password URIs
      [
        'empty-user-pg',
        `postgres://:${SECRET}@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'empty-user-redis',
        `redis://:${SECRET}@redis.internal:6379/0`,
        'redis://[REDACTED]@redis.internal:6379/0',
      ],
      [
        'empty-user-https',
        `https://:${SECRET}@api.example.com/v1`,
        'https://[REDACTED]@api.example.com/v1',
      ],
      [
        'empty-pass-pg',
        `postgres://${SECRET}:@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      // Class 2: libpq sslpassword, double-quoted, multiline, wide-spaces, unquoted-with-quotes, URI query
      [
        'kv-sslpassword',
        `host=db.internal sslpassword=${SECRET} dbname=prod`,
        'host=db.internal sslpassword=[REDACTED] dbname=prod',
      ],
      [
        'qs-sslpassword',
        `postgres://db.internal:5432/prod?user=admin&sslpassword=${SECRET}`,
        'postgres://db.internal:5432/prod?user=admin&sslpassword=[REDACTED]',
      ],
      [
        'qs-sslpassword-first-param',
        `postgres://db.internal:5432/prod?sslpassword=${SECRET}&sslmode=verify-full`,
        'postgres://db.internal:5432/prod?sslpassword=[REDACTED]&sslmode=verify-full',
      ],
      [
        'kv-double-quoted-password',
        `host=db.internal password="${SECRET}" dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-multiline-single-quoted-password',
        `host=db.internal password='line1\n${SECRET}' dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-wide-whitespace-password',
        `host=db.internal password     = ${SECRET} dbname=prod`,
        'host=db.internal password     = [REDACTED] dbname=prod',
      ],
      [
        'kv-unquoted-embedded-quote-password',
        `host=db.internal password=pre'${SECRET} dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-sslpassword-double-quoted',
        `host=db.internal sslpassword="${SECRET}" dbname=prod`,
        'host=db.internal sslpassword=[REDACTED] dbname=prod',
      ],
      [
        'kv-sslpassword-multiline-single-quoted',
        `host=db.internal sslpassword='line1\n${SECRET}' dbname=prod`,
        'host=db.internal sslpassword=[REDACTED] dbname=prod',
      ],
      [
        'kv-sslpassword-multiline-double-quoted',
        `host=db.internal sslpassword="line1\n${SECRET}" dbname=prod`,
        'host=db.internal sslpassword=[REDACTED] dbname=prod',
      ],
      [
        'kv-sslpassword-wide-spaces',
        `host=db.internal sslpassword     =     ${SECRET} dbname=prod`,
        'host=db.internal sslpassword     =     [REDACTED] dbname=prod',
      ],
      [
        'kv-sslpassword-unquoted-embedded-quote',
        `host=db.internal sslpassword=pre'${SECRET} dbname=prod`,
        'host=db.internal sslpassword=[REDACTED] dbname=prod',
      ],
      [
        'qs-sslpassword-multiline-quoted',
        `postgres://db.internal:5432/prod?sslpassword='line1\n${SECRET}'&user=admin`,
        'postgres://db.internal:5432/prod?sslpassword=[REDACTED]&user=admin',
      ],
      // Round 1 P1 #3: leading whitespace/bracket quoted credentials & JSON-escaped embedded quotes
      [
        'kv-single-quoted-leading-space',
        `host=db.internal password=' ${SECRET}' dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-single-quoted-leading-brace',
        `host=db.internal password='}${SECRET}' dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-single-quoted-leading-newline',
        `host=db.internal password='\n${SECRET}' dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-single-quoted-leading-comma-quote',
        `host=db.internal password=',"${SECRET}' dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-double-quoted-leading-space',
        `host=db.internal password=" ${SECRET}" dbname=prod`,
        'host=db.internal password=[REDACTED] dbname=prod',
      ],
      [
        'kv-sslpassword-leading-space',
        `host=db.internal sslpassword=' ${SECRET}' dbname=prod`,
        'host=db.internal sslpassword=[REDACTED] dbname=prod',
      ],
      [
        'qs-password-leading-space-quoted',
        `postgres://db.internal:5432/prod?password=' ${SECRET}'&user=admin`,
        'postgres://db.internal:5432/prod?password=[REDACTED]&user=admin',
      ],
      [
        'kv-after-contraction-leading-space',
        `can't connect: host=db.internal password=' ${SECRET}' dbname=prod`,
        "can't connect: host=db.internal password=[REDACTED] dbname=prod",
      ],
      [
        'json-escaped-embedded-quote-3bs',
        String.raw`{"dsn":"host=db password=\"a\\\"${SECRET}\" dbname=prod"}`,
        '{"dsn":"host=db password=[REDACTED] dbname=prod"}',
      ],
      [
        'json-escaped-embedded-quote-5bs',
        String.raw`{"dsn":"host=db password=\"a\\\\\"${SECRET}\" dbname=prod"}`,
        '{"dsn":"host=db password=[REDACTED] dbname=prod"}',
      ],
      [
        'json-escaped-outer-close-6bs',
        String.raw`{"dsn":"host=db password=\"${SECRET}\\\\\\""}`.replace('""}', '"}'),
        '{"dsn":"host=db password=[REDACTED]"}',
      ],
      // Class 3: numeric-prefix / multi-@ passwords with hard boundaries and dotted-user portless URIs
      [
        'numpass-comma-kv',
        `postgres://admin:12345,k=${SECRET}@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'numpass-semi-kv',
        `postgres://admin:12345;k=${SECRET}@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'multi-at-comma-kv',
        `postgres://admin:p@ss,k=${SECRET}@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'multi-at-semi-kv',
        `postgres://admin:p@ss;k=${SECRET}@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'numpass-json-esc-nl',
        String.raw`postgres://admin:12345\n${SECRET}@db.internal:5432/prod`,
        'postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'numpass-attr-angle',
        `dsn=postgres://admin:12345>${SECRET}@db.internal:5432/prod`,
        'dsn=postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'numpass-paren-boundary',
        `(postgres://admin:12345)${SECRET}@db.internal:5432/prod`,
        '(postgres://[REDACTED]@db.internal:5432/prod',
      ],
      [
        'dotted-user-numpass-noport',
        `postgres://user.name:12345,${SECRET}@db.internal`,
        'postgres://[REDACTED]@db.internal',
      ],
    ];

    for (const [name, input, expected] of leakVectors) {
      const out = sanitizeStderr(input, []);
      expect(out, `${name} must redact`).toContain('[REDACTED]');
      expect(out, `${name} must not leak secret`).not.toContain(SECRET);
      expect(out, name).toBe(expected);
    }

    // Preserve no-credential URIs and adjacent emails (PR #27 negative contracts)
    const untouchedCases = [
      'ERROR: https://example.com:8443,alice@example.com',
      'ERROR: https://example.com:8443;alice@example.com',
      'ERROR: (https://example.com:8443)alice@example.com',
      'ERROR: <https://example.com:8443>alice@example.com',
      'ERROR: <a href=https://example.com:8443>mail:foo@bar.com</a>',
      String.raw`ERROR: {"msg":"https://example.com:8443\nalice@example.com"}`,
      'ERROR: primary=https://example.com,contact="alice:1@example.com"',
      'ERROR: postgres://u1:s1@h1,contact=bob@company.com?ref=1',
      'ERROR: postgres://u1:s1@h1;contact=bob@company.com?ref=1',
      'ERROR: <a href=postgres://u1:s1@h1>bob@company.com/x</a>',
      '{"dsn":"host=db password=","other":"ok"}',
      '"host=db password=" ok',
      "'host=db password=' ok",
    ];
    for (const input of untouchedCases) {
      const out = sanitizeStderr(input, []);
      if (input.includes('u1:s1@h1')) {
        expect(out).toBe(input.replace('u1:s1', '[REDACTED]'));
      } else {
        expect(out).toBe(input);
      }
    }

    // Linear O(N) performance on 80-200 KB adversarial inputs (< 100 ms each),
    // including Round 1 P1 #2 URI query backslash DoS and repeated `password=' ` inputs.
    const adversarial200k = [
      `ERROR: password     = ${'a'.repeat(200000)}`,
      `ERROR: ${'password   '.repeat(18000)}`,
      `ERROR: ${'sslpassword= '.repeat(15000)}`,
      `ERROR: ${"password=' ".repeat(18000)}`,
      `?password=${'\\'.repeat(80000)}`,
      `?password=${'\\'.repeat(200000)}`,
      `postgres://h/d?sslpassword=${'\\'.repeat(80000)}`,
      `postgres://h/d?sslpassword=${'\\'.repeat(200000)}`,
      `ERROR: postgres://admin:12345,${'k=1,'.repeat(50000)}@db.internal:5432/prod`,
      `ERROR: postgres://admin:p@${'ss,k=1@'.repeat(28000)}db.internal:5432/prod`,
      `ERROR: postgres://user.name:12345,${'a'.repeat(200000)}@db.internal`,
    ];
    for (const payload of adversarial200k) {
      const t0 = performance.now();
      const out = sanitizeStderr(payload, []);
      const elapsed = performance.now() - t0;
      expect(elapsed).toBeLessThan(100);
      expect(out.length).toBeGreaterThan(0);
    }
  });

  it('redacts PG 16/17 duplicate JSON object key value and untranslatable byte sequence errors across prefixes, embedded quotes, and forged multiline headers without breaking classifyRestoreDiagnostics (BC-R17-03)', () => {
    const pii = 'PII_SECRET_991827';
    const piiL2 = 'FORGED_LINE_2_TOKEN_774411';

    // 1. Single-line bare, psql:, and pg_restore: variants
    const singleLineCases: Array<[string, string, string]> = [
      [
        'bare duplicate JSON object key value',
        `ERROR:  duplicate JSON object key value: "${pii}"`,
        'ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'psql duplicate JSON object key value',
        `psql:<stdin>:1: ERROR:  duplicate JSON object key value: "${pii}"`,
        'psql:<stdin>:1: ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'pg_restore duplicate JSON object key value',
        `pg_restore: error: could not execute query: ERROR:  duplicate JSON object key value: "${pii}"`,
        'pg_restore: error: could not execute query: ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'embedded quotes duplicate JSON object key value',
        `ERROR:  duplicate JSON object key value: "prefix "${pii}" suffix"`,
        'ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'bare multi-byte untranslatable char sequence',
        'ERROR:  character with byte sequence 0xe2 0x82 0xac in encoding "UTF8" has no equivalent in encoding "LATIN1"',
        'ERROR:  character with byte sequence [REDACTED] in encoding "UTF8" has no equivalent in encoding "LATIN1"',
      ],
      [
        'psql multi-byte untranslatable char sequence',
        'psql:<stdin>:1: ERROR:  character with byte sequence 0xe2 0x82 0xac in encoding "UTF8" has no equivalent in encoding "LATIN1"',
        'psql:<stdin>:1: ERROR:  character with byte sequence [REDACTED] in encoding "UTF8" has no equivalent in encoding "LATIN1"',
      ],
      [
        'pg_restore 4-byte untranslatable char sequence',
        'pg_restore: error: could not execute query: ERROR:  character with byte sequence 0xf0 0x9f 0x98 0x80 in encoding "UTF8" has no equivalent in encoding "WIN1252"',
        'pg_restore: error: could not execute query: ERROR:  character with byte sequence [REDACTED] in encoding "UTF8" has no equivalent in encoding "WIN1252"',
      ],
      [
        'bare single-byte untranslatable char sequence',
        'ERROR:  character with byte sequence 0x80 in encoding "WIN1252" has no equivalent in encoding "SQL_ASCII"',
        'ERROR:  character with byte sequence [REDACTED] in encoding "WIN1252" has no equivalent in encoding "SQL_ASCII"',
      ],
    ];

    for (const [name, input, expected] of singleLineCases) {
      const cleaned = sanitizeStderr(input, []);
      expect(cleaned, name).toBe(expected);
      expect(cleaned, name).not.toContain(pii);
      expect(cleaned, name).not.toContain('0xe2');
      expect(cleaned, name).not.toContain('0xf0');
      expect(cleaned, name).not.toContain('0x80');
      expect(classifyRestoreDiagnostics(cleaned), `${name} diagnostics`).toEqual([]);
    }

    // 2. Multiline fail-closed latching with forged HINT:/ERROR:/DETAIL:/pg_restore: lines
    const multilineForgedCases: Array<[string, string, string]> = [
      [
        'multiline duplicate JSON key with forged HINT and ERROR',
        [
          `psql:<stdin>:1: ERROR:  duplicate JSON object key value: "${pii}`,
          `HINT:  ${piiL2}`,
          `ERROR:  ${piiL2}`,
          `DETAIL:  ${piiL2}`,
          `pg_restore: warning: ${piiL2}`,
          'closing"',
          'psql:<stdin>:2: ERROR:  current transaction is aborted',
        ].join('\n'),
        'psql:<stdin>:1: ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'multiline duplicate JSON key with embedded quote on line 1 and forged HINT/ERROR',
        [
          `ERROR:  duplicate JSON object key value: "${pii}"`,
          `HINT:  ${piiL2}`,
          `ERROR:  ${piiL2}`,
          'tail"',
        ].join('\n'),
        'ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'multiline truncated duplicate JSON key without closing quote',
        [
          `ERROR:  duplicate JSON object key value: "${pii}`,
          `HINT:  ${piiL2}`,
          `ERROR:  ${piiL2}`,
        ].join('\n'),
        'ERROR:  duplicate JSON object key value: "[REDACTED]"',
      ],
      [
        'untranslatable char sequence followed by forged HINT/ERROR and COPY context',
        [
          'psql:<stdin>:1: ERROR:  character with byte sequence 0xe2 0x82 0xac in encoding "UTF8" has no equivalent in encoding "LATIN1"',
          `HINT:  ${piiL2}`,
          `ERROR:  ${piiL2}`,
          `CONTEXT:  COPY public.t, line 1: "${pii}"`,
        ].join('\n'),
        'psql:<stdin>:1: ERROR:  character with byte sequence [REDACTED] in encoding "UTF8" has no equivalent in encoding "LATIN1"',
      ],
      [
        'malformed/forged untranslatable char sequence fails closed',
        [
          `ERROR:  character with byte sequence 0xde 0xad ${pii}`,
          `HINT:  ${piiL2}`,
          `ERROR:  ${piiL2}`,
        ].join('\n'),
        'ERROR:  character with byte sequence [REDACTED]',
      ],
    ];

    for (const [name, input, expectedLine] of multilineForgedCases) {
      const cleaned = sanitizeStderr(input, []);
      expect(cleaned, name).not.toContain(pii);
      expect(cleaned, name).not.toContain(piiL2);
      expect(cleaned, name).not.toContain('0xe2');
      expect(cleaned, name).not.toContain('0xde');
      expect(cleaned, name).toContain(expectedLine);
    }

    // 3. Preserve classifyRestoreDiagnostics() compatibility on legitimate errors
    const diagnosticSamples: Array<[string, string]> = [
      ['ERROR:  extension "postgis" is not available', 'missing_extension_or_search_path'],
      ['ERROR:  role "rdsadmin" does not exist', 'missing_role_or_ownership'],
      [
        'ERROR:  operation not supported on hypertables that have compression enabled',
        'timescaledb_compressed_hypertable',
      ],
      [
        'ERROR:  unrecognized configuration parameter "transaction_timeout"',
        'pg_version_mismatch',
      ],
    ];
    for (const [raw, expectedCode] of diagnosticSamples) {
      const cleaned = sanitizeStderr(raw, []);
      expect(classifyRestoreDiagnostics(cleaned).map((d) => d.code), raw).toEqual([expectedCode]);
    }
  });
});
