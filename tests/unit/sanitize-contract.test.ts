import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { extractErrorInfo, runCli } from '../../src/cli.js';
import { generateEd25519KeyPair, signReport } from '../../src/crypto.js';
import { renderHtmlReport, renderMarkdownReport } from '../../src/renderers.js';
import {
  sanitizeJsonValue,
  serializeSanitizedJson,
  stripUnsafeControlAndBidi,
} from '../../src/sanitize.js';
import { buildAndSignVerificationReport } from '../../src/verify.js';

// Matches every C0 control char (0x00..0x1f), DEL (0x7f), C1 control char (0x80..0x9f),
// Unicode BiDi controls (U+061C, U+200E..U+200F, U+202A..U+202E, U+2066..U+2069),
// and Unicode line/paragraph separators (U+2028, U+2029).
const STRICT_SINGLE_LINE_UNSAFE_RE =
  /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/;

// Matches unsafe C0/C1/BiDi characters in multiline outputs where \n and \t are allowed.
const MULTILINE_UNSAFE_RE =
  /[\x00-\x08\x0b\x0c\x0d\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/;

// Matches JSON-escaped C0/C1/DEL/BiDi/line-separator code points inside raw JSON text
// (e.g. \u001b, \u0000, \u007f, \u0085, \u202e, \u2066, \u200e, \u061c, \u2028, \u2029).
const JSON_ESCAPED_UNSAFE_RE =
  /\\u(?:00[01][0-9a-fA-F]|007[fF]|00[89][0-9a-fA-F]|061[cC]|200[eEfF]|202[89a-eA-E]|206[6-9])/;

const ALL_C0_CONTROL_CHARS = Array.from({ length: 0x20 }, (_, i) => String.fromCharCode(i)).join('');
const ALL_DEL_AND_C1_CONTROL_CHARS = Array.from({ length: 0x21 }, (_, i) =>
  String.fromCharCode(0x7f + i),
).join('');
const ALL_BIDI_CONTROLS =
  '\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069';
const ANSI_CSI_AND_OSC =
  '\x1b[31mRED\x1b[0m\x1b]8;;https://evil.example\x07LINK\x1b]8;;\x07\x9b32mC1CSI\x9d0;title\x9c\x1bP1$r\x1b\\';

const COMBINED_ATTACK_PAYLOAD =
  `PREFIX${ANSI_CSI_AND_OSC}${ALL_C0_CONTROL_CHARS}${ALL_DEL_AND_C1_CONTROL_CHARS}\x9c${ALL_BIDI_CONTROLS}\u2028\u2029\ud800SUFFIX`;

function createMemoryIo() {
  const stdoutLines: string[] = [];
  const stderrLines: string[] = [];
  return {
    io: {
      stdout: (line: string) => stdoutLines.push(line),
      stderr: (line: string) => stderrLines.push(line),
    },
    get stdout() {
      return stdoutLines.join('\n');
    },
    get stderr() {
      return stderrLines.join('\n');
    },
  };
}

function assertCleanSingleLine(value: string, label: string): void {
  expect(typeof value, `${label}: must be primitive string`).toBe('string');
  expect(value, `${label}: must not contain raw control/ANSI/BiDi`).not.toMatch(
    STRICT_SINGLE_LINE_UNSAFE_RE,
  );
  expect(value, `${label}: must not contain ESC`).not.toContain('\x1b');
  expect(value, `${label}: must not contain lone high surrogate`).not.toContain('\ud800');
}

function assertCleanJsonOutput(rawJson: string, label: string): unknown {
  expect(rawJson, `${label}: raw JSON must not contain literal unsafe chars`).not.toMatch(
    STRICT_SINGLE_LINE_UNSAFE_RE,
  );
  expect(rawJson, `${label}: raw JSON must not contain escaped unsafe unicode`).not.toMatch(
    JSON_ESCAPED_UNSAFE_RE,
  );
  expect(rawJson, `${label}: raw JSON must not contain escaped OSC/CSI remnants`).not.toContain(
    'https://evil.example',
  );
  let parsed: unknown;
  expect(() => {
    parsed = JSON.parse(rawJson);
  }, `${label}: must remain valid JSON`).not.toThrow();
  return parsed;
}

describe('non-string terminal sanitization negative contracts (BC PR #15 guardrail)', () => {
  it('sanitizes every non-string payload type passed directly to stripUnsafeControlAndBidi', () => {
    let statefulCalls = 0;
    const statefulToStringObj = {
      toString() {
        statefulCalls++;
        return statefulCalls === 1 ? 'first-clean' : COMBINED_ATTACK_PAYLOAD;
      },
    };

    const nullProtoPoisonedTag = Object.create(null) as Record<PropertyKey, unknown>;
    nullProtoPoisonedTag[Symbol.toStringTag] = `\x1b[31mTAG\u202e\x00`;

    const hostileThrowingObj = {
      toString() {
        throw new Error('toString failed');
      },
      valueOf() {
        throw new Error('valueOf failed');
      },
      get [Symbol.toStringTag]() {
        throw new Error('toStringTag failed');
      },
    };

    const u8CustomToString = new Uint8Array(Buffer.from(COMBINED_ATTACK_PAYLOAD, 'utf8'));
    Object.defineProperty(u8CustomToString, 'toString', {
      value: () => COMBINED_ATTACK_PAYLOAD,
    });

    const cases: Array<[string, unknown, string?]> = [
      ['Error instance', new Error(COMBINED_ATTACK_PAYLOAD), 'Error: PREFIX'],
      [
        'Error with poisoned name',
        Object.assign(new TypeError(COMBINED_ATTACK_PAYLOAD), {
          name: `\x1b[31mBadErr\u202e\x07`,
        }),
        'BadErr: PREFIX',
      ],
      [
        'plain object with custom toString()',
        { toString: () => COMBINED_ATTACK_PAYLOAD },
        'PREFIX',
      ],
      [
        'plain object with custom valueOf() and undefined toString',
        { toString: undefined, valueOf: () => COMBINED_ATTACK_PAYLOAD },
        'PREFIX',
      ],
      [
        'plain object with Symbol.toPrimitive',
        { [Symbol.toPrimitive]: () => COMBINED_ATTACK_PAYLOAD },
        'PREFIX',
      ],
      ['stateful toString() object (single-coercion TOCTOU guard)', statefulToStringObj, 'first-clean'],
      ['boxed String with attack payload', new String(COMBINED_ATTACK_PAYLOAD), 'PREFIX'],
      ['boxed String with clean text', new String('plain-boxed'), 'plain-boxed'],
      ['array containing attack payloads', [COMBINED_ATTACK_PAYLOAD, '\u202eSECOND'], 'SECOND'],
      ['nested arrays', [[COMBINED_ATTACK_PAYLOAD], ['\x1b[31mDEEP']], 'DEEP'],
      ['nested JSON object', { outer: { inner: [COMBINED_ATTACK_PAYLOAD] } }, '[object Object]'],
      ['number primitive', 42, '42'],
      ['negative zero / NaN / Infinity', Number.NaN, 'NaN'],
      ['boxed Number', new Number(99), '99'],
      ['boolean true', true, 'true'],
      ['boolean false', false, 'false'],
      ['boxed Boolean', new Boolean(false), 'false'],
      ['null', null, 'null'],
      ['undefined', undefined, 'undefined'],
      ['Buffer with attack payload', Buffer.from(COMBINED_ATTACK_PAYLOAD, 'utf8'), 'PREFIX'],
      ['raw Uint8Array bytes', new TextEncoder().encode(COMBINED_ATTACK_PAYLOAD)],
      ['Uint8Array with custom toString()', u8CustomToString, 'PREFIX'],
      ['Object.create(null)', Object.create(null), '[object Object]'],
      ['Object.create(null) with poisoned Symbol.toStringTag', nullProtoPoisonedTag, '[object TAG]'],
      ['hostile throwing object', hostileThrowingObj, '[unprintable object]'],
      ['BigInt', 12345678901234567890n, '12345678901234567890'],
      ['Symbol with attack description', Symbol(COMBINED_ATTACK_PAYLOAD), 'Symbol(PREFIX'],
    ];

    for (const [label, payload, expectedSubstring] of cases) {
      const singleLine = stripUnsafeControlAndBidi(payload);
      assertCleanSingleLine(singleLine, `${label} (single-line)`);
      expect(singleLine, `${label}: must strip OSC hyperlink URI`).not.toContain(
        'https://evil.example',
      );
      if (expectedSubstring !== undefined) {
        expect(singleLine, `${label}: expected preserved visible token`).toContain(expectedSubstring);
      }

      const multiline = stripUnsafeControlAndBidi(payload, { preserveNewlines: true });
      expect(typeof multiline, `${label} (multiline): must be primitive string`).toBe('string');
      expect(multiline, `${label} (multiline): must not contain unsafe chars`).not.toMatch(
        MULTILINE_UNSAFE_RE,
      );
      expect(multiline, `${label} (multiline): must not contain ESC`).not.toContain('\x1b');
    }

    // Verify stateful toString() was invoked only once per stripUnsafeControlAndBidi call (2 calls total)
    expect(statefulCalls).toBe(2);
  });

  it('strips every individual C0 (0x00..0x1f), DEL (0x7f), C1 (0x80..0x9f), and BiDi code point from coerced values', () => {
    // Test every single C0 code point (0x00..0x1f)
    for (let code = 0x00; code <= 0x1f; code++) {
      const ch = String.fromCharCode(code);
      const boxed = new String(`A${ch}B`);
      const out = stripUnsafeControlAndBidi(boxed);
      assertCleanSingleLine(out, `C0 U+${code.toString(16).padStart(4, '0')}`);
      if (code === 0x09 || code === 0x0a || code === 0x0d) {
        expect(out).toBe('A B');
      } else if (code === 0x1b) {
        // ESC + 'B' is stripped as a 2-byte ECMA-48 escape sequence
        expect(out).toBe('A');
      } else {
        expect(out).toBe('AB');
      }
    }

    // Test DEL (0x7f) and every single C1 code point (0x80..0x9f)
    const c1SequenceStarters = new Set([0x90, 0x98, 0x9b, 0x9d, 0x9e, 0x9f]);
    for (let code = 0x7f; code <= 0x9f; code++) {
      const ch = String.fromCharCode(code);
      const obj = { toString: () => `A${ch}B` };
      const out = stripUnsafeControlAndBidi(obj);
      assertCleanSingleLine(out, `C1 U+${code.toString(16).padStart(4, '0')}`);
      if (c1SequenceStarters.has(code)) {
        // 8-bit DCS/SOS/CSI/OSC/PM/APC introducers consume the trailing 'B' sequence byte
        expect(out).toBe('A');
      } else {
        expect(out).toBe('AB');
      }
    }

    // Test every single Unicode BiDi control character
    const bidiCodes = [
      0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068,
      0x2069,
    ];
    for (const code of bidiCodes) {
      const ch = String.fromCharCode(code);
      const arr = [`A${ch}B`];
      const out = stripUnsafeControlAndBidi(arr);
      assertCleanSingleLine(out, `BiDi U+${code.toString(16).padStart(4, '0')}`);
      expect(out).toBe('AB');
    }
  });

  it('recursively sanitizes nested JSON structures and coerced non-strings via sanitizeJsonValue / serializeSanitizedJson without corrupting JSON', () => {
    const circular: Record<string, unknown> = { label: COMBINED_ATTACK_PAYLOAD };
    circular.self = circular;

    const payload = {
      [`\x1b[31mkey\u202e\x00`]: COMBINED_ATTACK_PAYLOAD,
      nested: {
        arr: [
          new String(COMBINED_ATTACK_PAYLOAD),
          new Error(COMBINED_ATTACK_PAYLOAD),
          Buffer.from(COMBINED_ATTACK_PAYLOAD, 'utf8'),
          new TextEncoder().encode(COMBINED_ATTACK_PAYLOAD),
          {
            toJSON() {
              return { inner: COMBINED_ATTACK_PAYLOAD, count: 7 };
            },
          },
          {
            toJSON(): unknown {
              throw new Error('bad toJSON');
            },
            toString() {
              return COMBINED_ATTACK_PAYLOAD;
            },
          },
          42,
          true,
          false,
          null,
          undefined,
        ],
      },
      boxedNum: new Number(12),
      boxedBool: new Boolean(true),
      big: 99n,
      validDate: new Date('2026-12-31T00:00:00.000Z'),
      invalidDate: new Date('invalid'),
      circular,
    };

    const jsonStr = serializeSanitizedJson(payload);
    const parsed = assertCleanJsonOutput(jsonStr, 'serializeSanitizedJson') as Record<
      string,
      unknown
    >;

    expect(parsed.key).toContain('PREFIX');
    expect(parsed.key).toContain('SUFFIX');
    expect(parsed.boxedNum).toBe(12);
    expect(parsed.boxedBool).toBe(true);
    expect(parsed.big).toBe('99');
    expect(parsed.validDate).toBe('2026-12-31T00:00:00.000Z');
    expect(parsed.invalidDate).toBeNull();

    const nested = parsed.nested as { arr: unknown[] };
    expect(Array.isArray(nested.arr)).toBe(true);
    expect(nested.arr[0]).toContain('PREFIX');
    expect(nested.arr[1]).toContain('Error: PREFIX');
    expect(nested.arr[2]).toContain('PREFIX');
    expect(typeof nested.arr[3]).toBe('string');
    expect(nested.arr[4]).toMatchObject({ count: 7 });
    expect((nested.arr[4] as { inner: string }).inner).toContain('PREFIX');
    expect(nested.arr[5]).toContain('PREFIX');
    expect(nested.arr[6]).toBe(42);
    expect(nested.arr[7]).toBe(true);
    expect(nested.arr[8]).toBe(false);
    expect(nested.arr[9]).toBeNull();
    expect(nested.arr[10]).toBeNull();

    const circ = parsed.circular as { label: string; self: string };
    expect(circ.label).toContain('PREFIX');
    expect(circ.self).toBe('[Circular]');

    // Top-level undefined still serializes to valid JSON ("null")
    expect(serializeSanitizedJson(undefined)).toBe('null');
    expect(sanitizeJsonValue(null)).toBeNull();
  });

  it('closes the verify.ts AssertionResult.actual non-string bypass across JSON, Markdown, and HTML reports', () => {
    const pair = generateEd25519KeyPair();

    const nonStringActuals: Array<[string, unknown]> = [
      ['boxed String', new String(COMBINED_ATTACK_PAYLOAD)],
      ['array', [COMBINED_ATTACK_PAYLOAD]],
      ['custom toString object', { toString: () => COMBINED_ATTACK_PAYLOAD }],
      ['custom valueOf object', { toString: undefined, valueOf: () => COMBINED_ATTACK_PAYLOAD }],
      ['nested object', { raw: [COMBINED_ATTACK_PAYLOAD] }],
      ['Error instance', new Error(COMBINED_ATTACK_PAYLOAD)],
      ['Buffer', Buffer.from(COMBINED_ATTACK_PAYLOAD, 'utf8')],
      ['Uint8Array', new TextEncoder().encode(COMBINED_ATTACK_PAYLOAD)],
      ['boolean', true],
      ['undefined', undefined],
    ];

    const envelope = buildAndSignVerificationReport({
      drillId: '11111111-2222-3333-4444-555555555555',
      timestampUtc: '2026-12-31T00:00:00.000Z',
      label: new String(COMBINED_ATTACK_PAYLOAD) as unknown as string,
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'nightly.sql',
        sizeBytes: 128,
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
        restoreDurationMs: 50,
        verificationDurationMs: 25,
        rtoMs: 175,
        rtoTargetSeconds: null,
      },
      restore: { success: true, exitCode: 0, errorSummary: null },
      tables: [{ schema: 'public', table: 'users', columnCount: 2, rowCount: 55 }],
      assertions: [
        {
          type: 'rows',
          name: 'public.users>=50',
          passed: true,
          expected: '>= 50',
          actual: 55,
          detail: 'numeric actual preserved',
        },
        {
          type: 'sql',
          name: 'null_actual',
          passed: false,
          expected: 'truthy',
          actual: null,
          detail: 'null actual preserved',
        },
        ...nonStringActuals.map(([label, actual], idx) => ({
          type: 'sql' as const,
          name: `non_string_${idx}_${label.replace(/[^a-zA-Z0-9_]/g, '_')}`,
          passed: false,
          expected: 'truthy',
          actual: actual as unknown as string,
          detail: `tested ${label}`,
        })),
      ],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });

    // Legitimate number and null actuals remain unchanged
    expect(envelope.report.assertions[0]?.actual).toBe(55);
    expect(envelope.report.assertions[1]?.actual).toBeNull();

    // Every non-string actual must have been coerced to a clean primitive string
    for (let i = 0; i < nonStringActuals.length; i++) {
      const actual = envelope.report.assertions[i + 2]?.actual;
      assertCleanSingleLine(actual as string, `assertion actual (${nonStringActuals[i]![0]})`);
    }

    // Serialized signed report JSON, Markdown, and HTML must contain zero control/ANSI/BiDi sequences
    const reportJson = JSON.stringify(envelope);
    assertCleanJsonOutput(reportJson, 'signed report JSON');

    const md = renderMarkdownReport(envelope);
    expect(md).not.toMatch(MULTILINE_UNSAFE_RE);
    expect(md).not.toContain('\x1b');

    const html = renderHtmlReport(envelope);
    expect(html).not.toMatch(MULTILINE_UNSAFE_RE);
    expect(html).not.toContain('\x1b');
  });

  describe('CLI terminal and --json error/verify-sig paths with unknown thrown & non-string values', () => {
    let tmpDir: string;

    beforeEach(async () => {
      tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-sanitize-contract-'));
    });

    afterEach(async () => {
      vi.restoreAllMocks();
      await fsp.rm(tmpDir, { recursive: true, force: true });
    });

    it('sanitizes every unknown thrown value in runCli (human-readable AND --json error paths, exit 2)', async () => {
      const dummySql = path.join(tmpDir, 'dummy.sql');
      await fsp.writeFile(dummySql, 'SELECT 1;\n', 'utf8');

      const nullProtoPoisoned = Object.create(null) as Record<PropertyKey, unknown>;
      nullProtoPoisoned[Symbol.toStringTag] = `\x1b[31mNULLPROTO\u202e`;

      const thrownCases: Array<[string, unknown]> = [
        ['Error with ANSI/C0/C1/BiDi', new Error(COMBINED_ATTACK_PAYLOAD)],
        [
          'Error with non-string message & name',
          Object.assign(new Error('placeholder'), {
            message: [COMBINED_ATTACK_PAYLOAD],
            name: { toString: () => `\x1b[31mPoisonName\u202e\x07` },
          }),
        ],
        ['plain object with custom toString()', { toString: () => COMBINED_ATTACK_PAYLOAD }],
        [
          'plain object with custom valueOf()',
          { toString: undefined, valueOf: () => COMBINED_ATTACK_PAYLOAD },
        ],
        [
          'plain error-like object with non-string message/name',
          {
            message: new String(COMBINED_ATTACK_PAYLOAD),
            name: [`\x1b]8;;https://evil.example\x07ErrArr\x1b]8;;\x07`],
          },
        ],
        ['boxed String', new String(COMBINED_ATTACK_PAYLOAD)],
        ['array', [COMBINED_ATTACK_PAYLOAD, '\u202eTAIL']],
        ['nested JSON object', { a: { b: [COMBINED_ATTACK_PAYLOAD] } }],
        ['number', 404],
        ['boolean', false],
        ['null', null],
        ['undefined', undefined],
        ['Buffer', Buffer.from(COMBINED_ATTACK_PAYLOAD, 'utf8')],
        ['Uint8Array', new TextEncoder().encode(COMBINED_ATTACK_PAYLOAD)],
        ['Object.create(null)', Object.create(null)],
        ['Object.create(null) with poisoned toStringTag', nullProtoPoisoned],
      ];

      for (const [label, thrownValue] of thrownCases) {
        // Direct extractErrorInfo check
        const info = extractErrorInfo(thrownValue, 'Error');
        assertCleanSingleLine(info.message, `extractErrorInfo.message (${label})`);
        assertCleanSingleLine(info.errorType, `extractErrorInfo.errorType (${label})`);

        // 1. Human-readable CLI error path
        vi.spyOn(fsp, 'stat').mockRejectedValueOnce(thrownValue);
        const capText = createMemoryIo();
        const textCode = await runCli(['verify', dummySql], capText.io);
        expect(textCode, `${label} (text exit code)`).toBe(2);
        expect(capText.stdout, `${label} (text stdout empty)`).toBe('');
        assertCleanSingleLine(capText.stderr, `${label} (text stderr)`);
        expect(capText.stderr, `${label} (text stderr prefix)`).toMatch(/^Error: /);

        // 2. --json CLI error path
        vi.spyOn(fsp, 'stat').mockRejectedValueOnce(thrownValue);
        const capJson = createMemoryIo();
        const jsonCode = await runCli(['verify', dummySql, '--json'], capJson.io);
        expect(jsonCode, `${label} (json exit code)`).toBe(2);
        assertCleanSingleLine(capJson.stderr, `${label} (json stderr)`);
        const parsed = assertCleanJsonOutput(capJson.stdout, `${label} (json stdout)`) as {
          status: string;
          error: string;
          errorType: string;
          exitCode: number;
        };
        expect(parsed.status, `${label}: status`).toBe('ERROR');
        expect(parsed.exitCode, `${label}: exitCode`).toBe(2);
        assertCleanSingleLine(parsed.error, `${label}: parsed.error`);
        assertCleanSingleLine(parsed.errorType, `${label}: parsed.errorType`);
      }
    });

    it('sanitizes non-string report fields in verify-sig across BOTH text and --json outputs (exit 1)', async () => {
      const pair = generateEd25519KeyPair();
      const pubPath = path.join(tmpDir, 'trusted.pub');
      await fsp.writeFile(pubPath, pair.publicKeyPem, 'utf8');

      const baseReport = {
        tool: { name: 'backupcert', version: '0.1.4' },
        drillId: '11111111-2222-3333-4444-555555555555',
        timestampUtc: '2026-12-31T00:00:00.000Z',
        label: null,
        status: 'PASS' as const,
        frameworks: ['SOC2-A1.3'],
        backup: {
          fileName: 'a.sql',
          sizeBytes: 10,
          sha256: 'a'.repeat(64),
          detectedFormat: 'plain' as const,
          formatUsed: 'plain' as const,
        },
        environment: {
          pgImage: 'postgres:16-alpine',
          postgresVersion: 'PostgreSQL 16.6',
          networkMode: 'none' as const,
          containerDestroyed: true,
          keepContainer: false,
        },
        timing: {
          bootDurationMs: 1,
          restoreDurationMs: 1,
          verificationDurationMs: 1,
          rtoMs: 3,
          rtoTargetMs: null,
          rtoWithinTarget: null,
        },
        restore: { success: true, exitCode: 0, errorSummary: null },
        inventory: { schemaCount: 0, tableCount: 0, totalRows: 0, tables: [] },
        assertions: [],
        signing: {
          keyMode: 'provided' as const,
          algorithm: 'Ed25519' as const,
          publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
        },
      };

      const nonStringFieldVariants: Array<[string, unknown]> = [
        ['array with ANSI/C0/C1/BiDi', [COMBINED_ATTACK_PAYLOAD]],
        ['nested object/array', { nested: [COMBINED_ATTACK_PAYLOAD] }],
        ['number', 1337],
        ['boolean', true],
        ['null', null],
      ];

      for (const [variantLabel, badVal] of nonStringFieldVariants) {
        const mutated = structuredClone(baseReport) as Record<string, unknown>;
        (mutated.environment as Record<string, unknown>).networkMode = badVal;
        mutated.status = badVal;
        mutated.drillId = badVal;

        const signed = signReport(
          mutated as unknown as Parameters<typeof signReport>[0],
          pair.privateKey,
          'provided',
        );
        const repPath = path.join(
          tmpDir,
          `non-string-${variantLabel.replace(/[^a-zA-Z0-9]+/g, '-')}.json`,
        );
        await fsp.writeFile(repPath, JSON.stringify(signed), 'utf8');

        // 1. Human-readable mode
        const capText = createMemoryIo();
        expect(
          await runCli(['verify-sig', repPath, '--pubkey', pubPath], capText.io),
          `${variantLabel} (text)`,
        ).toBe(1);
        expect(capText.stdout, `${variantLabel} (text stdout)`).not.toMatch(MULTILINE_UNSAFE_RE);
        expect(capText.stderr, `${variantLabel} (text stderr)`).not.toMatch(MULTILINE_UNSAFE_RE);
        expect(capText.stderr, `${variantLabel} (text stderr no ESC)`).not.toContain('\x1b');
        expect(capText.stderr, `${variantLabel} (text stderr no OSC URI)`).not.toContain(
          'https://evil.example',
        );

        // 2. --json mode
        const capJson = createMemoryIo();
        expect(
          await runCli(['verify-sig', repPath, '--pubkey', pubPath, '--json'], capJson.io),
          `${variantLabel} (json)`,
        ).toBe(1);
        expect(capJson.stderr, `${variantLabel} (json stderr)`).toBe('');
        const parsed = assertCleanJsonOutput(capJson.stdout, `${variantLabel} (json stdout)`) as {
          valid: boolean;
          errors: string[];
          drillId: string | null;
          status: string | null;
        };
        expect(parsed.valid, `${variantLabel}: valid`).toBe(false);
        expect(parsed.errors.length, `${variantLabel}: errors non-empty`).toBeGreaterThan(0);
        expect(parsed.drillId, `${variantLabel}: non-string drillId normalized to null`).toBeNull();
        expect(parsed.status, `${variantLabel}: non-string status normalized to null`).toBeNull();
      }
    });
  });
});
