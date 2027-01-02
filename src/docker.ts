import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { Readable, Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import {
  evaluateSqlStdout,
  sanitizeScalarValue,
  validateReadOnlyAssertionSql,
} from './assertions.js';
import {
  assertSupportedDecompressedGzipPayload,
  createTarFrameValidatorTransform,
} from './format.js';
import { isValidDockerImageRef, stripUnsafeControlAndBidi } from './sanitize.js';
import {
  AssertionResult,
  BackupFormat,
  DEFAULT_PG_IMAGE,
  ExtensionInventoryEntry,
  RestoreDiagnosticCode,
  RestoreFailureDiagnostic,
  RestoreTool,
  SqlAssertionSpec,
  TableInventoryEntry,
} from './types.js';

const execFileAsync = promisify(execFile);

const PG_USER = 'postgres';
const PG_DB = 'backupcert_verify';
const MAX_STDERR_CHARS = 2000;
const MAX_SET_TIMEOUT_MS = 0x7fffffff;

function clampTimeoutMs(timeoutMs: number): number {
  return Math.min(MAX_SET_TIMEOUT_MS, Math.max(1, Math.round(timeoutMs)));
}

export class DockerUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DockerUnavailableError';
  }
}

export class TimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TimeoutError';
  }
}

export function remainingTimeoutMs(deadlineMs: number, nowMs = performance.now()): number {
  const remaining = Math.round(deadlineMs - nowMs);
  if (remaining <= 0) {
    throw new TimeoutError('Operation exceeded the configured --timeout budget');
  }
  return remaining;
}

export function generateContainerName(): string {
  return `backupcert-${crypto.randomBytes(8).toString('hex')}`;
}

// Column-0 uppercase-only PostgreSQL diagnostic prefixes; never match indented or mixed-case continuation lines.
const PG_SEVERITY_TAG_RE =
  /^(ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|LOG|DEBUG[1-5]|DETAIL|HINT|CONTEXT):(?:\s{0,16}|$)/;
// When exiting a redacted multiline block, strictly require libpq's canonical 2+ spaces after the tag.
const PG_STRICT_SEVERITY_TAG_RE =
  /^(ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|LOG|DEBUG[1-5]|DETAIL|HINT|CONTEXT):\s{2,16}/;
// Subsequent PostgreSQL diagnostic sections allowed to terminate fail-closed DETAIL: / CONTEXT: blocks.
// Only similarly fail-closed DETAIL:/CONTEXT: (plus stmt/tool boundaries) may terminate fail-closed DETAIL:,
// never unredacted HINT:/WARNING:/ERROR: lines.
const PG_STRICT_POST_DETAIL_SECTION_RE = /^(DETAIL|CONTEXT):\s{2,16}/;
const PG_STRICT_POST_CONTEXT_SECTION_RE = /^(CONTEXT):\s{2,16}/;
const PG_STMT_TAG_RE = /^(?:LINE\s{1,8}\d{1,10}|STATEMENT|QUERY|Command was):/;
const PG_TOOL_PREFIX_RE = /^(?:psql|pg_restore):/;
const PG_STRICT_PSQL_ERROR_RE = /^psql:(?:<stdin>|stdin):\d+:\s{0,4}(?:ERROR|FATAL|PANIC):\s{2,16}/;
const PG_STRICT_PG_RESTORE_RE =
  /^pg_restore:\s{1,4}(?:error|warning|detail|hint|while PROCESSING|from TOC)(?::|\s|$)/;
const PG_STRICT_PG_RESTORE_QUERY_ERROR_RE =
  /^pg_restore:\s{1,4}error:\s{1,4}(?:could not execute query|COPY failed for table "(?:[^"\n]|""){1,128}"):\s{1,4}(?:ERROR|FATAL|PANIC):\s{2,16}/;
const PG_SAFE_FAIL_CLOSED_PG_RESTORE_RE =
  /^pg_restore:\s{1,4}(?:error:\s{1,4}processing of archive failed|warning:\s{1,4}errors ignored on restore:\s{1,4}\d{1,10}|while PROCESSING TOC:)\s*$/;
const PG_SAFE_SIMPLE_IDENT_RE = '"[a-zA-Z_][a-zA-Z0-9_$]{0,62}"';
const PG_SAFE_FAIL_CLOSED_ERROR_BODY_RE = new RegExp(
  '^(?:' +
    'current transaction is aborted(?:, commands ignored until end of transaction block)?' +
    '|statement failed' +
    '|processing of archive failed' +
    '|syntax error at end of input' +
    '|invalid XML (?:content|document|comment|processing instruction)' +
    '|invalid input syntax for type (?:json|jsonb|xml)' +
    '|canceling statement due to (?:statement timeout|user request|lock timeout)' +
    `|null value in column ${PG_SAFE_SIMPLE_IDENT_RE}(?: of relation ${PG_SAFE_SIMPLE_IDENT_RE})? violates not-null constraint` +
    `|duplicate key value violates unique constraint ${PG_SAFE_SIMPLE_IDENT_RE}` +
    `|new row for relation ${PG_SAFE_SIMPLE_IDENT_RE} violates (?:check|partition) constraint(?: ${PG_SAFE_SIMPLE_IDENT_RE})?` +
    `|insert or update on table ${PG_SAFE_SIMPLE_IDENT_RE} violates foreign key constraint ${PG_SAFE_SIMPLE_IDENT_RE}` +
    `|update or delete on table ${PG_SAFE_SIMPLE_IDENT_RE} violates foreign key constraint ${PG_SAFE_SIMPLE_IDENT_RE}(?: on table ${PG_SAFE_SIMPLE_IDENT_RE})?` +
    `|conflicting key value violates exclusion constraint ${PG_SAFE_SIMPLE_IDENT_RE}` +
    `|permission denied(?: for (?:table|schema|sequence|function|relation|database) ${PG_SAFE_SIMPLE_IDENT_RE})?` +
    ')\\.?$',
  'i',
);
const PG_FAIL_CLOSED_COPY_TABLE_PREFIX_RE =
  /(COPY failed for table )"(?:[^"\n]|""){1,128}"/i;
const PG_FAIL_CLOSED_QUOTED_IDENT_GLOBAL_RE = /"(?:[^"\n]|""){1,128}"/g;
const PG_FAIL_CLOSED_REDACT_TYPE_RE =
  /^(invalid input syntax for(?:\s{1,4}type)?\s{1,4}|invalid input value for enum\s{1,4}|value too long for type\s{1,4}|invalid\s{1,4}value\s{1,4}for\s{1,4}parameter\s{1,4}).*?(:\s{0,8}"\[REDACTED\]"\.?)$/i;
const PG_FAIL_CLOSED_REDACT_ENCODING_RE =
  /^(invalid\s{1,4}byte\s{1,4}sequence\s{1,4}for\s{1,4}encoding\s{1,4}).*?(:\s{0,8}\[REDACTED\])$/i;
const PG_FAIL_CLOSED_REDACT_EXPECTED_RE =
  /^(Expected\s{1,4}).*?(,\s{0,4}but found\s{1,4}"\[REDACTED\]"\.?)$/i;
const PG_FAIL_CLOSED_REDACT_AT_OR_NEAR_RE =
  /^(?:trailing junk after|unterminated|invalid Unicode)\s.*?(at or near\s{1,4}"\[REDACTED\]"\.?)$/i;
const PG_TOOL_NESTED_SEV_RE =
  /^(ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|LOG|DEBUG[1-5]|DETAIL|HINT|CONTEXT):(?:\s{0,16}|$)/i;

const MAX_HEADER_SCAN_CHARS = 512;
const MAX_BODY_PREFIX_CHARS = 384;
const MAX_DETAIL_SUFFIX_TAIL_CHARS = 384;

function isAsciiWordChar(code: number): boolean {
  return isAsciiAlpha(code) || isAsciiDigit(code) || code === 0x5f;
}

function isLibpqHorizSpace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0b || code === 0x0c;
}

// Strictly linear O(N) scanner for libpq conninfo and URI query `password=` / `sslpassword=`
// parameters. Handles arbitrary horizontal whitespace around `=`, single- and double-quoted
// values (including multiline values and backslash escapes), JSON-escaped quoted values,
// unquoted values containing quotes or `\ `, and URI query `?`/`&` parameters.
function redactLibpqPasswordParams(input: string): string {
  const lower = input.toLowerCase();
  const len = input.length;
  let searchFrom = 0;
  let lastEmit = 0;
  let chunks: string[] | null = null;

  // Cached per-line unescaped quote totals and monotonic cursor so outer closing-quote
  // disambiguation remains strictly O(N) across repeated `password=` / `sslpassword=` matches.
  let cachedLineStart = -1;
  let cachedLineEnd = -1;
  let lineTotalSingle = 0;
  let lineTotalDouble = 0;
  let quoteCursorPos = 0;
  let cursorSingleBefore = 0;
  let cursorDoubleBefore = 0;
  let cursorBsRun = 0;

  const isCountedSingleQuoteAt = (pos: number, lineStart: number, lineEnd: number): boolean => {
    if (
      pos > lineStart &&
      pos + 1 < lineEnd &&
      isAsciiAlpha(input.charCodeAt(pos - 1)) &&
      isAsciiAlpha(input.charCodeAt(pos + 1))
    ) {
      return false;
    }
    return true;
  };

  const isOuterClosingQuoteForEmptyValue = (pos: number, quote: '"' | "'"): boolean => {
    const nextIdx = pos + 1;
    const hasStructuralFollow =
      nextIdx >= len ||
      isUriWhitespace(input.charCodeAt(nextIdx)) ||
      input[nextIdx] === '}' ||
      input[nextIdx] === ']' ||
      input[nextIdx] === ')' ||
      (input[nextIdx] === ',' &&
        nextIdx + 1 < len &&
        (input[nextIdx + 1] === '"' || input[nextIdx + 1] === "'"));
    if (!hasStructuralFollow) {
      return false;
    }

    if (pos < cachedLineStart || pos >= cachedLineEnd) {
      const prevNl = pos > 0 ? input.lastIndexOf('\n', pos - 1) : -1;
      cachedLineStart = prevNl === -1 ? 0 : prevNl + 1;
      const nextNl = input.indexOf('\n', pos);
      cachedLineEnd = nextNl === -1 ? len : nextNl;
      lineTotalSingle = 0;
      lineTotalDouble = 0;
      let bsRun = 0;
      for (let i = cachedLineStart; i < cachedLineEnd; i++) {
        const c = input[i]!;
        if (c === '\\') {
          bsRun++;
          continue;
        }
        if (bsRun % 2 === 0) {
          if (c === '"') {
            lineTotalDouble++;
          } else if (c === "'" && isCountedSingleQuoteAt(i, cachedLineStart, cachedLineEnd)) {
            lineTotalSingle++;
          }
        }
        bsRun = 0;
      }
      quoteCursorPos = cachedLineStart;
      cursorSingleBefore = 0;
      cursorDoubleBefore = 0;
      cursorBsRun = 0;
    }

    while (quoteCursorPos < pos) {
      const c = input[quoteCursorPos]!;
      if (c === '\\') {
        cursorBsRun++;
      } else {
        if (cursorBsRun % 2 === 0) {
          if (c === '"') {
            cursorDoubleBefore++;
          } else if (
            c === "'" &&
            isCountedSingleQuoteAt(quoteCursorPos, cachedLineStart, cachedLineEnd)
          ) {
            cursorSingleBefore++;
          }
        }
        cursorBsRun = 0;
      }
      quoteCursorPos++;
    }

    const beforeCount = quote === '"' ? cursorDoubleBefore : cursorSingleBefore;
    const totalCount = quote === '"' ? lineTotalDouble : lineTotalSingle;
    const afterCount = totalCount - beforeCount - 1;
    // Only treat `quote` at `pos` as an outer closing quote for an empty value when an
    // unmatched opening quote of the same kind preceded it on the same line AND the remaining
    // quotes of that kind on the line are balanced (even), failing closed on any ambiguity.
    return beforeCount % 2 === 1 && afterCount >= 0 && afterCount % 2 === 0;
  };

  while (searchFrom < len) {
    const idx = lower.indexOf('password', searchFrom);
    if (idx === -1) {
      break;
    }
    const afterWord = idx + 8;
    const hasSslPrefix = idx >= 3 && lower.slice(idx - 3, idx) === 'ssl';
    const keyStart = hasSslPrefix ? idx - 3 : idx;
    if (keyStart > 0 && isAsciiWordChar(input.charCodeAt(keyStart - 1))) {
      searchFrom = afterWord;
      continue;
    }

    let p = afterWord;
    while (p < len && isLibpqHorizSpace(input.charCodeAt(p))) {
      p++;
    }
    if (p >= len || input[p] !== '=') {
      searchFrom = p;
      continue;
    }
    p++; // consume '='
    while (p < len && isLibpqHorizSpace(input.charCodeAt(p))) {
      p++;
    }
    const valueStart = p;
    if (valueStart >= len) {
      break;
    }

    const prevCh = keyStart > 0 ? input[keyStart - 1]! : '';
    const isQueryParam = prevCh === '?' || prevCh === '&';
    const firstCh = input[valueStart]!;

    if (
      firstCh === '\n' ||
      firstCh === '\r' ||
      (isQueryParam && (firstCh === '&' || firstCh === '#'))
    ) {
      searchFrom = valueStart;
      continue;
    }

    if (
      (firstCh === '"' || firstCh === "'") &&
      isOuterClosingQuoteForEmptyValue(valueStart, firstCh)
    ) {
      searchFrom = valueStart + 1;
      continue;
    }

    let valueEnd = valueStart;
    if (firstCh === "'" || firstCh === '"') {
      valueEnd = valueStart + 1;
      while (valueEnd < len) {
        const ch = input[valueEnd]!;
        if (ch === '\\') {
          valueEnd = Math.min(len, valueEnd + 2);
          continue;
        }
        if (ch === firstCh) {
          valueEnd++;
          break;
        }
        valueEnd++;
      }
    } else if (isQueryParam) {
      let trailingBackslashes = 0;
      while (valueEnd < len) {
        const ch = input[valueEnd]!;
        const code = input.charCodeAt(valueEnd);
        if (ch === '&' || ch === '#' || isUriWhitespace(code)) {
          break;
        }
        if (ch === '\\') {
          if (
            trailingBackslashes % 2 === 0 &&
            isJsonControlOrWhitespaceEscapeBodyAt(input, valueEnd)
          ) {
            break;
          }
          trailingBackslashes++;
          valueEnd++;
          continue;
        }
        trailingBackslashes = 0;
        if (ch === '"' || ch === "'" || ch === '>' || ch === ')' || ch === ']' || ch === '}') {
          const nextIdx = valueEnd + 1;
          if (
            nextIdx >= len ||
            isUriWhitespace(input.charCodeAt(nextIdx)) ||
            input[nextIdx] === '}' ||
            input[nextIdx] === ']' ||
            input[nextIdx] === ')' ||
            input[nextIdx] === '>' ||
            (input[nextIdx] === ',' &&
              nextIdx + 1 < len &&
              (input[nextIdx + 1] === '"' || input[nextIdx + 1] === "'"))
          ) {
            break;
          }
        }
        valueEnd++;
      }
    } else if (
      firstCh === '\\' &&
      valueStart + 1 < len &&
      (input[valueStart + 1] === '"' || input[valueStart + 1] === "'")
    ) {
      const quote = input[valueStart + 1]!;
      valueEnd = valueStart + 2;
      while (valueEnd < len) {
        const ch = input[valueEnd]!;
        if (ch === '\\') {
          // Count the full consecutive backslash run so embedded escaped quotes (`\\\"`,
          // `\\\\\"`, etc.) never prematurely terminate redaction; only a single `\<quote>`
          // closes the JSON-escaped value, while even runs leave a following quote unescaped
          // (outer JSON closing quote).
          let bsEnd = valueEnd;
          while (bsEnd < len && input[bsEnd] === '\\') {
            bsEnd++;
          }
          const bsCount = bsEnd - valueEnd;
          if (bsCount === 1 && bsEnd < len && input[bsEnd] === quote) {
            valueEnd = bsEnd + 1;
            break;
          }
          if (bsCount % 2 === 1 && bsEnd < len && input[bsEnd] === quote) {
            valueEnd = bsEnd + 1;
            continue;
          }
          valueEnd = bsEnd;
          continue;
        }
        if (ch === quote) {
          break;
        }
        valueEnd++;
      }
    } else {
      while (valueEnd < len) {
        const ch = input[valueEnd]!;
        const code = input.charCodeAt(valueEnd);
        if (isUriWhitespace(code)) {
          break;
        }
        if (ch === '\\') {
          if (valueEnd + 1 < len && input[valueEnd + 1] !== '\n' && input[valueEnd + 1] !== '\r') {
            valueEnd += 2;
            continue;
          }
          valueEnd++;
          continue;
        }
        if (ch === '"' || ch === "'") {
          const nextIdx = valueEnd + 1;
          if (
            nextIdx >= len ||
            isUriWhitespace(input.charCodeAt(nextIdx)) ||
            input[nextIdx] === '}' ||
            input[nextIdx] === ']' ||
            input[nextIdx] === ')' ||
            (input[nextIdx] === ',' &&
              nextIdx + 1 < len &&
              (input[nextIdx + 1] === '"' || input[nextIdx + 1] === "'"))
          ) {
            break;
          }
        }
        valueEnd++;
      }
    }

    if (valueEnd === valueStart) {
      searchFrom = valueStart + 1;
      continue;
    }

    if (chunks === null) {
      chunks = [];
    }
    chunks.push(input.slice(lastEmit, valueStart), '[REDACTED]');
    lastEmit = valueEnd;
    searchFrom = valueEnd;
  }

  if (chunks === null) {
    return input;
  }
  chunks.push(input.slice(lastEmit));
  return chunks.join('');
}

const WEB_URI_SCHEMES = new Set(['http', 'https', 'ws', 'wss']);

function isValidTcpPort(input: string, portStart: number, portEnd: number): boolean {
  const portLen = portEnd - portStart;
  if (portLen < 1 || portLen > 5) {
    return false;
  }
  if (portLen > 1 && input[portStart] === '0') {
    return false;
  }
  let value = 0;
  for (let i = portStart; i < portEnd; i++) {
    const code = input.charCodeAt(i);
    if (!isAsciiDigit(code)) {
      return false;
    }
    value = value * 10 + (code - 0x30);
  }
  return value >= 1 && value <= 65535;
}

function isAsciiAlpha(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isUriSchemeContChar(code: number): boolean {
  return (
    isAsciiAlpha(code) ||
    isAsciiDigit(code) ||
    code === 0x2b || // +
    code === 0x2d || // -
    code === 0x2e // .
  );
}

function isUriWhitespace(code: number): boolean {
  return (
    code === 0x20 ||
    (code >= 0x09 && code <= 0x0d) ||
    code === 0xa0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000 ||
    code === 0xfeff
  );
}

function isSmartQuoteCode(code: number): boolean {
  return code === 0xab || code === 0xbb || (code >= 0x2018 && code <= 0x201f);
}

function isNonAsciiHostCode(code: number): boolean {
  if (code < 0xa0 || isUriWhitespace(code)) {
    return false;
  }
  if (
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x206f) ||
    isSmartQuoteCode(code)
  ) {
    return false;
  }
  return true;
}

function isBackslashEscapeAt(input: string, pos: number): boolean {
  if (pos + 1 >= input.length || input[pos] !== '\\') {
    return false;
  }
  const next = input[pos + 1]!;
  if (
    next === '"' ||
    next === "'" ||
    next === '\\' ||
    next === 'n' ||
    next === 'r' ||
    next === 't' ||
    next === 'b' ||
    next === 'f' ||
    next === '/'
  ) {
    return true;
  }
  if (next === 'u' && pos + 5 < input.length) {
    return (
      isAsciiHexDigit(input.charCodeAt(pos + 2)) &&
      isAsciiHexDigit(input.charCodeAt(pos + 3)) &&
      isAsciiHexDigit(input.charCodeAt(pos + 4)) &&
      isAsciiHexDigit(input.charCodeAt(pos + 5))
    );
  }
  return false;
}

function parseHex4(input: string, pos: number): number {
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const code = input.charCodeAt(pos + i);
    let digit: number;
    if (code >= 0x30 && code <= 0x39) {
      digit = code - 0x30;
    } else if (code >= 0x41 && code <= 0x46) {
      digit = code - 0x41 + 10;
    } else if (code >= 0x61 && code <= 0x66) {
      digit = code - 0x61 + 10;
    } else {
      return -1;
    }
    value = (value << 4) | digit;
  }
  return value;
}

// O(1) check for the body of a JSON whitespace/control escape (`\n`, `\r`, `\t`, or `\uXXXX`
// decoding to U+0000..U+0020, U+007F, U+2028, or U+2029) when the caller has already verified
// that the backslash at `pos` is unescaped.
function isJsonControlOrWhitespaceEscapeBodyAt(input: string, pos: number): boolean {
  if (pos + 1 >= input.length) {
    return false;
  }
  const next = input[pos + 1]!;
  if (next === 'n' || next === 'r' || next === 't') {
    return true;
  }
  if (next === 'u' && pos + 5 < input.length) {
    const cp = parseHex4(input, pos + 2);
    if (cp === -1) {
      return false;
    }
    return cp <= 0x20 || cp === 0x7f || cp === 0x2028 || cp === 0x2029 || isUriWhitespace(cp);
  }
  return false;
}

// Matches ONLY true JSON whitespace/control escape sequences (`\n`, `\r`, `\t`, or `\uXXXX`
// decoding to U+0000..U+0020, U+007F, U+2028, or U+2029) at an unescaped backslash position.
// Printable JSON escapes like `\u0021` (`!`), `\u0026` (`&`), `\u003c` (`<`), `\u003e` (`>`)
// are never treated as whitespace/control breaks.
function isJsonControlOrWhitespaceEscapeAt(input: string, pos: number): boolean {
  if (pos + 1 >= input.length || input[pos] !== '\\') {
    return false;
  }
  if (countPrecedingBackslashes(input, pos) % 2 !== 0) {
    return false;
  }
  return isJsonControlOrWhitespaceEscapeBodyAt(input, pos);
}

function findUriSchemeStart(input: string, colonSlashIdx: number, minStart: number): number {
  const floor = Math.max(minStart, colonSlashIdx - 32);
  let i = colonSlashIdx;
  while (i > floor && isUriSchemeContChar(input.charCodeAt(i - 1))) {
    i--;
  }
  while (i < colonSlashIdx && !isAsciiAlpha(input.charCodeAt(i))) {
    i++;
  }
  return i < colonSlashIdx ? i : -1;
}

// Parses an RFC 3986 IPv6 literal host with optional RFC 6874 Zone ID (e.g. `[::1]`,
// `[2001:db8::1]`, `[::ffff:127.0.0.1]`, `[fe80::1%25eth0]`). Returns index after `]` or -1.
function parseIpv6HostLiteral(input: string, start: number, limit: number): number {
  if (start >= limit || input[start] !== '[') {
    return -1;
  }
  let i = start + 1;
  let hasColon = false;
  let colonRun = 0;
  let prevDot = false;
  const ipv6Start = i;

  while (i < limit) {
    const ch = input[i]!;
    if (ch === ']' || ch === '%') {
      break;
    }
    const code = input.charCodeAt(i);
    if (ch === ':') {
      hasColon = true;
      colonRun++;
      if (colonRun > 2) {
        return -1;
      }
      prevDot = false;
      i++;
      continue;
    }
    colonRun = 0;
    if (ch === '.') {
      if (i === ipv6Start || prevDot) {
        return -1;
      }
      prevDot = true;
      i++;
      continue;
    }
    if (isAsciiHexDigit(code)) {
      prevDot = false;
      i++;
      continue;
    }
    return -1;
  }

  if (!hasColon || prevDot || i - ipv6Start < 2 || i >= limit) {
    return -1;
  }

  if (input[i] === '%') {
    i++;
    const zoneStart = i;
    while (i < limit && input[i] !== ']') {
      const ch = input[i]!;
      const code = input.charCodeAt(i);
      if (ch === '%') {
        if (
          i + 2 >= limit ||
          !isAsciiHexDigit(input.charCodeAt(i + 1)) ||
          !isAsciiHexDigit(input.charCodeAt(i + 2))
        ) {
          return -1;
        }
        i += 3;
        continue;
      }
      if (
        isAsciiAlpha(code) ||
        isAsciiDigit(code) ||
        ch === '.' ||
        ch === '_' ||
        ch === '~' ||
        ch === '-'
      ) {
        i++;
        continue;
      }
      return -1;
    }
    if (i === zoneStart || i >= limit) {
      return -1;
    }
  }

  if (input[i] !== ']') {
    return -1;
  }
  return i + 1;
}

// Parses an IPv4 address, ASCII reg-name (including pct-encoded octets), or non-ASCII IDN host.
// Returns index immediately after the host or -1.
function parseRegNameHost(input: string, start: number, limit: number): number {
  let i = start;
  let hasLabelChar = false;
  let prevDot = false;

  while (i < limit) {
    const ch = input[i]!;
    const code = input.charCodeAt(i);
    if (isAsciiAlpha(code) || isAsciiDigit(code) || isNonAsciiHostCode(code)) {
      hasLabelChar = true;
      prevDot = false;
      i++;
      continue;
    }
    if (ch === '_') {
      prevDot = false;
      i++;
      continue;
    }
    if (ch === '-') {
      if (i === start || prevDot) {
        break;
      }
      prevDot = false;
      i++;
      continue;
    }
    if (ch === '.') {
      if (i === start || prevDot) {
        break;
      }
      prevDot = true;
      i++;
      continue;
    }
    if (ch === '%') {
      if (
        i + 2 < limit &&
        isAsciiHexDigit(input.charCodeAt(i + 1)) &&
        isAsciiHexDigit(input.charCodeAt(i + 2))
      ) {
        hasLabelChar = true;
        prevDot = false;
        i += 3;
        continue;
      }
      break;
    }
    break;
  }

  if (i === start || !hasLabelChar) {
    return -1;
  }
  return i;
}

interface ParsedHostPort {
  hostEnd: number;
  end: number;
  hasPort: boolean;
  isIpv6: boolean;
}

// Parses a single `<host>[:<digits>]` (or empty-host `:<digits>` for libpq when allowed).
function parseSingleHostPort(
  input: string,
  start: number,
  limit: number,
  allowEmptyHostWithPort: boolean,
): ParsedHostPort | null {
  if (start >= limit) {
    return null;
  }
  if (allowEmptyHostWithPort && input[start] === ':') {
    let portEnd = start + 1;
    while (portEnd < limit && isAsciiDigit(input.charCodeAt(portEnd))) {
      portEnd++;
    }
    if (portEnd === start + 1) {
      return null;
    }
    return { hostEnd: start, end: portEnd, hasPort: true, isIpv6: false };
  }
  const isIpv6 = input[start] === '[';
  const hostEnd = isIpv6
    ? parseIpv6HostLiteral(input, start, limit)
    : parseRegNameHost(input, start, limit);
  if (hostEnd === -1) {
    return null;
  }
  if (hostEnd < limit && input[hostEnd] === ':') {
    let portEnd = hostEnd + 1;
    while (portEnd < limit && isAsciiDigit(input.charCodeAt(portEnd))) {
      portEnd++;
    }
    if (portEnd === hostEnd + 1) {
      // Allow a trailing prose colon at token end (e.g. `...db.internal: permission denied`),
      // while rejecting non-numeric `user:pass` colons.
      if (hostEnd + 1 >= input.length || isUriWhitespace(input.charCodeAt(hostEnd + 1))) {
        return { hostEnd, end: hostEnd, hasPort: false, isIpv6 };
      }
      return null;
    }
    return { hostEnd, end: portEnd, hasPort: true, isIpv6 };
  }
  return { hostEnd, end: hostEnd, hasPort: false, isIpv6 };
}

function hostLooksLikeNetworkHost(
  input: string,
  hostStart: number,
  hostEnd: number,
  isIpv6: boolean,
): boolean {
  if (isIpv6) {
    return true;
  }
  const hostLen = hostEnd - hostStart;
  if (hostLen === 9 && input.slice(hostStart, hostEnd).toLowerCase() === 'localhost') {
    return true;
  }
  for (let i = hostStart; i < hostEnd; i++) {
    if (input[i] === '.') {
      return true;
    }
  }
  return false;
}

function isHostTerminator(
  input: string,
  pos: number,
  hasPort: boolean,
  allowPostPortColon: boolean,
): boolean {
  if (pos >= input.length) {
    return true;
  }
  const code = input.charCodeAt(pos);
  if (code <= 0x1f || code === 0x7f || isUriWhitespace(code) || isSmartQuoteCode(code)) {
    return true;
  }
  const ch = input[pos]!;
  if (
    ch === '/' ||
    ch === '?' ||
    ch === '#' ||
    ch === '"' ||
    ch === "'" ||
    ch === '`' ||
    ch === '<' ||
    ch === '>' ||
    ch === ',' ||
    ch === ';' ||
    ch === ')' ||
    ch === '}' ||
    ch === ']'
  ) {
    return true;
  }
  if (ch === '\\' && isBackslashEscapeAt(input, pos)) {
    return true;
  }
  if (ch === ':') {
    if (allowPostPortColon && hasPort) {
      return true;
    }
    return pos + 1 >= input.length || isUriWhitespace(input.charCodeAt(pos + 1));
  }
  if (ch === '.' || ch === '!') {
    if (pos + 1 >= input.length) {
      return true;
    }
    const nextCode = input.charCodeAt(pos + 1);
    const nextCh = input[pos + 1]!;
    if (
      nextCode <= 0x1f ||
      nextCode === 0x7f ||
      isUriWhitespace(nextCode) ||
      isSmartQuoteCode(nextCode) ||
      nextCh === '"' ||
      nextCh === "'" ||
      nextCh === '`' ||
      nextCh === ')' ||
      nextCh === ']' ||
      nextCh === '}' ||
      nextCh === '>'
    ) {
      return true;
    }
  }
  return false;
}

// Parses a libpq authority host specification: `<host[:port]>(,<host[:port]>)*`, where each
// comma-separated member must itself be a valid host[:port] followed by a valid terminator
// (so CSV fields like `,contact=bob@company.com` or `,postgres://...` are never absorbed).
function parseAuthorityHostSpec(
  input: string,
  start: number,
  limit: number,
): ParsedHostPort | null {
  const first = parseSingleHostPort(input, start, limit, true);
  if (first === null || !isHostTerminator(input, first.end, first.hasPort, true)) {
    return null;
  }
  let end = first.end;
  let hasPort = first.hasPort;
  let isIpv6 = first.isIpv6;

  while (end < limit && input[end] === ',') {
    const next = parseSingleHostPort(input, end + 1, limit, true);
    if (next === null || !isHostTerminator(input, next.end, next.hasPort, true)) {
      break;
    }
    end = next.end;
    hasPort = next.hasPort;
    isIpv6 = isIpv6 || next.isIpv6;
  }

  return { hostEnd: first.hostEnd, end, hasPort, isIpv6 };
}

function isKeyAssignAfterSeparator(input: string, sepPos: number, limit: number): boolean {
  const start = sepPos + 1;
  if (start >= limit) {
    return false;
  }
  const firstCh = input[start]!;
  if (
    firstCh === '"' ||
    firstCh === "'" ||
    (firstCh === '\\' &&
      start + 1 < limit &&
      (input[start + 1] === '"' || input[start + 1] === "'"))
  ) {
    return true;
  }
  let i = start;
  while (i < limit) {
    const ch = input[i]!;
    const code = input.charCodeAt(i);
    if (
      isAsciiAlpha(code) ||
      isAsciiDigit(code) ||
      ch === '_' ||
      ch === '-' ||
      ch === '.'
    ) {
      i++;
      continue;
    }
    break;
  }
  return i > start && i < limit && input[i] === '=';
}

function isHardFieldBoundary(
  input: string,
  pos: number,
  limit: number,
  opener: string,
  tokenEndsWithMatchingBracket: boolean,
): boolean {
  if (pos >= limit) {
    return true;
  }
  const ch = input[pos]!;
  // JSON escaped whitespace/control break immediately after a valid host
  // (e.g. `{"err":"postgres://admin:SECRET@db:5432\nbob@company.com"}`)
  if (ch === '\\' && isJsonControlOrWhitespaceEscapeAt(input, pos)) {
    return true;
  }
  // HTML attribute tag close (e.g. `<a href=https://example.com:8443>mail:foo@bar.com</a>`
  // or `<a href=postgres://u1:s1@h1>bob@company.com/x</a>`)
  if (ch === '>' && opener === '=') {
    return true;
  }
  // Structured CSV/key-value field boundary (e.g. `,contact=bob@company.com`, `,"email":...`)
  if ((ch === ',' || ch === ';') && isKeyAssignAfterSeparator(input, pos, limit)) {
    return true;
  }
  // Matching closing bracket when the enclosing token does not itself end with that bracket
  // (e.g. `(postgres://u1:s1@h1)bob@company.com` vs `(postgres://admin:p@ss)w@db:5432)`).
  if (
    !tokenEndsWithMatchingBracket &&
    ((opener === '(' && ch === ')') ||
      (opener === '[' && ch === ']') ||
      (opener === '{' && ch === '}'))
  ) {
    return true;
  }
  // Closing quote of an outer quoted phrase followed by field punctuation (e.g. `"msg url","email"`)
  if ((ch === '"' || ch === "'") && pos + 1 < limit) {
    const after = input[pos + 1]!;
    if (after === ',' || after === ';' || after === ':' || after === '=') {
      return true;
    }
  }
  return false;
}

function countPrecedingBackslashes(input: string, pos: number): number {
  let count = 0;
  let i = pos - 1;
  while (i >= 0 && input[i] === '\\') {
    count++;
    i--;
  }
  return count;
}

type WrapperSpec =
  | { kind: 'none' }
  | { kind: 'char'; closer: string; allowBackslashEscape: boolean; allowDoubleSingleQuote: boolean }
  | { kind: 'escaped'; quote: '"' | "'" }
  | { kind: 'angle' };

function detectWrapper(input: string, schemeStart: number): { opener: string; wrapper: WrapperSpec } {
  if (schemeStart <= 0) {
    return { opener: '', wrapper: { kind: 'none' } };
  }
  const opener = input[schemeStart - 1]!;
  if (opener === '"' || opener === "'") {
    const bs = countPrecedingBackslashes(input, schemeStart - 1);
    if (bs % 2 === 1) {
      return { opener: `\\${opener}`, wrapper: { kind: 'escaped', quote: opener } };
    }
    return {
      opener,
      wrapper: {
        kind: 'char',
        closer: opener,
        allowBackslashEscape: true,
        allowDoubleSingleQuote: opener === "'",
      },
    };
  }
  if (opener === '<') {
    return { opener, wrapper: { kind: 'angle' } };
  }
  if (opener === '`') {
    return {
      opener,
      wrapper: {
        kind: 'char',
        closer: '`',
        allowBackslashEscape: false,
        allowDoubleSingleQuote: false,
      },
    };
  }
  if (opener === '\u201c') {
    return {
      opener,
      wrapper: {
        kind: 'char',
        closer: '\u201d',
        allowBackslashEscape: false,
        allowDoubleSingleQuote: false,
      },
    };
  }
  if (opener === '\u2018') {
    return {
      opener,
      wrapper: {
        kind: 'char',
        closer: '\u2019',
        allowBackslashEscape: false,
        allowDoubleSingleQuote: false,
      },
    };
  }
  if (opener === '\u00ab') {
    return {
      opener,
      wrapper: {
        kind: 'char',
        closer: '\u00bb',
        allowBackslashEscape: false,
        allowDoubleSingleQuote: false,
      },
    };
  }
  return { opener, wrapper: { kind: 'none' } };
}

function scanAuthorityLimit(
  input: string,
  authorityStart: number,
  wrapper: WrapperSpec,
): { scanLimit: number; stopKind: 'hard' | 'closer' | 'space-or-eof' } {
  const len = input.length;
  let escaped = false;
  let angleDepth = wrapper.kind === 'angle' ? 1 : 0;

  for (let i = authorityStart; i < len; i++) {
    const ch = input[i]!;
    const code = input.charCodeAt(i);
    if (ch === '/' || ch === '?' || ch === '#') {
      return { scanLimit: i, stopKind: 'hard' };
    }
    if (isUriWhitespace(code)) {
      return { scanLimit: i, stopKind: 'space-or-eof' };
    }

    if (wrapper.kind === 'angle') {
      if (ch === '<') {
        angleDepth++;
      } else if (ch === '>') {
        angleDepth--;
        if (angleDepth === 0) {
          return { scanLimit: i, stopKind: 'closer' };
        }
      }
      continue;
    }

    if (wrapper.kind === 'escaped') {
      if (ch === '\\') {
        // Count backslash run to distinguish `\"` (escaped quote delimiter) from `\\\"`
        // (escaped quote literal inside doubly-escaped JSON).
        let bsEnd = i;
        while (bsEnd < len && input[bsEnd] === '\\') {
          bsEnd++;
        }
        const bsCount = bsEnd - i;
        if (bsCount === 1 && bsEnd < len && input[bsEnd] === wrapper.quote) {
          return { scanLimit: i, stopKind: 'closer' };
        }
        i = bsEnd - 1;
      }
      continue;
    }

    if (wrapper.kind === 'char') {
      if (ch === wrapper.closer && !escaped) {
        // Support SQL doubled single quotes (`''`) inside `'...'` without premature termination.
        if (wrapper.allowDoubleSingleQuote && i + 1 < len && input[i + 1] === "'") {
          i++;
          continue;
        }
        return { scanLimit: i, stopKind: 'closer' };
      }
      escaped = wrapper.allowBackslashEscape && ch === '\\' && !escaped;
    }
  }

  return { scanLimit: len, stopKind: 'space-or-eof' };
}

interface AtCandidate {
  atIdx: number;
  end: number;
  hasPort: boolean;
  isIpv6: boolean;
  reachesAuthorityEnd: boolean;
  reachesHardDelimiter: boolean;
}

function scanAtCandidates(
  input: string,
  authorityStart: number,
  scanLimit: number,
  stopKind: 'hard' | 'closer' | 'space-or-eof',
  opener: string,
  tokenEndsWithMatchingBracket: boolean,
): AtCandidate | null {
  const len = input.length;
  let firstColonIdx = -1;
  let firstCandidate: AtCandidate | null = null;
  let endCandidate: AtCandidate | null = null;
  let hardBoundaryCandidate: AtCandidate | null = null;
  let strongPostBoundaryCandidate: AtCandidate | null = null;

  for (let i = authorityStart; i < scanLimit; i++) {
    const ch = input[i]!;
    if (ch === ':' && firstColonIdx === -1) {
      firstColonIdx = i;
      continue;
    }
    if (ch !== '@') {
      continue;
    }
    // Require a `:` in userinfo and at least one credential character (supports both
    // empty-username `://:SECRET@host` and empty-password `://SECRET:@host` URIs, while
    // skipping bare `://user@host` without `:` and empty `://:@host`).
    if (firstColonIdx === -1 || i - authorityStart <= 1) {
      continue;
    }

    let candidateEnd = -1;
    let hasPort = false;
    let isIpv6 = false;

    if (i + 1 === scanLimit) {
      if (scanLimit < len && (input[scanLimit] === '/' || input[scanLimit] === '?')) {
        candidateEnd = scanLimit;
      }
    } else {
      const parsed = parseAuthorityHostSpec(input, i + 1, scanLimit);
      if (parsed !== null) {
        candidateEnd = parsed.end;
        hasPort = parsed.hasPort;
        isIpv6 = parsed.isIpv6;
      }
    }

    if (candidateEnd === -1) {
      continue;
    }

    const reachesHardDelimiter = stopKind === 'hard' && candidateEnd === scanLimit;
    let reachesAuthorityEnd = candidateEnd === scanLimit;
    if (!reachesAuthorityEnd && candidateEnd === scanLimit - 1) {
      const tailCh = input[candidateEnd]!;
      const tailCode = input.charCodeAt(candidateEnd);
      if (
        tailCh === ')' ||
        tailCh === ']' ||
        tailCh === '}' ||
        tailCh === '.' ||
        tailCh === '!' ||
        tailCh === ':' ||
        tailCh === ',' ||
        tailCh === ';' ||
        tailCh === '"' ||
        tailCh === "'" ||
        tailCh === '`' ||
        isSmartQuoteCode(tailCode)
      ) {
        reachesAuthorityEnd = true;
      }
    }
    if (!reachesAuthorityEnd && hasPort && candidateEnd < scanLimit && input[candidateEnd] === ':') {
      reachesAuthorityEnd = true;
    }

    const candidate: AtCandidate = {
      atIdx: i,
      end: candidateEnd,
      hasPort,
      isIpv6,
      reachesAuthorityEnd,
      reachesHardDelimiter,
    };

    if (hardBoundaryCandidate !== null) {
      // Only override an earlier hard-boundary candidate when it lacked explicit `:port`/IPv6
      // authority evidence and a later candidate in the same authority carries `:port` or IPv6
      // (e.g. `postgres://admin:p@ss,k=SECRET@db.internal:5432/prod`), while preventing
      // adjacent emails (`postgres://u1:s1@h1,contact=bob@company.com?ref=1`) from being swallowed.
      if (
        !hardBoundaryCandidate.hasPort &&
        !hardBoundaryCandidate.isIpv6 &&
        (hasPort || isIpv6)
      ) {
        strongPostBoundaryCandidate = candidate;
      }
      continue;
    }

    if (firstCandidate === null) {
      firstCandidate = candidate;
    }
    if (reachesAuthorityEnd) {
      endCandidate = candidate;
    }

    // Hard field/tag/bracket boundary immediately after a valid `@<host>` normally closes
    // this URI so a subsequent `@` in an adjacent field cannot swallow across it.
    if (
      candidateEnd < scanLimit &&
      isHardFieldBoundary(input, candidateEnd, scanLimit, opener, tokenEndsWithMatchingBracket)
    ) {
      hardBoundaryCandidate = candidate;
    }
  }

  if (hardBoundaryCandidate !== null) {
    return strongPostBoundaryCandidate ?? hardBoundaryCandidate;
  }
  return endCandidate ?? firstCandidate;
}

// Structured, host-anchored linear O(N) scanner for redacting URI `user:password@` credentials.
// Handles unencoded quotes (`'`, `"`), SQL `''`, angle brackets (`<`, `>`), structural delimiters
// (`,`, `;`, `)`, `}`, `]`), backticks, smart quotes, escaped JSON quotes/escapes, multi-`@`
// passwords, libpq multi-host and empty-host+port URIs, RFC 3986 IPv6 literals with RFC 6874
// Zone IDs, and IDN hosts while preventing false redaction of credential-less URIs and
// cross-field email swallowing.
function redactUrlCredentials(input: string): string {
  const len = input.length;
  let searchFrom = 0;
  let lastEmit = 0;
  let cachedTokenEnd = 0;
  let chunks: string[] | null = null;

  const getTokenEnd = (pos: number): number => {
    if (pos < cachedTokenEnd) {
      return cachedTokenEnd;
    }
    let i = pos;
    while (i < len && !isUriWhitespace(input.charCodeAt(i))) {
      i++;
    }
    cachedTokenEnd = i;
    return i;
  };

  while (searchFrom < len) {
    const colonSlashIdx = input.indexOf('://', searchFrom);
    if (colonSlashIdx === -1) {
      break;
    }

    const authorityStart = colonSlashIdx + 3;
    const schemeStart = findUriSchemeStart(input, colonSlashIdx, lastEmit);
    if (schemeStart === -1 || authorityStart >= len) {
      searchFrom = authorityStart;
      continue;
    }

    const { opener, wrapper } = detectWrapper(input, schemeStart);
    const { scanLimit, stopKind } = scanAuthorityLimit(input, authorityStart, wrapper);

    const isBracketOpener = opener === '(' || opener === '[' || opener === '{';
    let tokenEndsWithMatchingBracket = false;
    if (isBracketOpener) {
      const tokenEnd = getTokenEnd(authorityStart);
      const lastTokenCh = tokenEnd > authorityStart ? input[tokenEnd - 1]! : '';
      tokenEndsWithMatchingBracket =
        (opener === '(' && lastTokenCh === ')') ||
        (opener === '[' && lastTokenCh === ']') ||
        (opener === '{' && lastTokenCh === '}');
    }

    // Check credential-less `<host>[:digits]` at `authorityStart`.
    // Only short-circuit immediately when it reaches a true URI/wrapper boundary (`scanLimit`)
    // (except angle-bracketed non-network hosts like `<postgres://admin:12345>SECRET@db:5432/prod>`
    // which may continue to an outer `>`). Because `[authorityStart, scanLimit]` intervals across
    // distinct `://` occurrences are pairwise disjoint, scanning candidates before deciding on
    // mid-token boundaries remains strictly linear O(N).
    const credLess = parseSingleHostPort(input, authorityStart, scanLimit, false);
    const credLessValid =
      credLess !== null && isHostTerminator(input, credLess.end, credLess.hasPort, false);
    const credLessIsNetworkHost =
      credLessValid &&
      hostLooksLikeNetworkHost(input, authorityStart, credLess.hostEnd, credLess.isIpv6);

    if (
      credLessValid &&
      credLess.end === scanLimit &&
      !(
        wrapper.kind === 'angle' &&
        stopKind === 'closer' &&
        scanLimit < len &&
        input[scanLimit] === '>' &&
        !credLessIsNetworkHost
      )
    ) {
      searchFrom = credLess.end;
      continue;
    }

    let chosen = scanAtCandidates(
      input,
      authorityStart,
      scanLimit,
      stopKind,
      opener,
      tokenEndsWithMatchingBracket,
    );

    // For angle-bracketed URIs (`<postgres://admin:p>w@db:5432/prod>`), if no credential or
    // credential-less host matched before the first `>`, check whether a later closing `>`
    // wraps the full URI on the same token (without crossing `<` or whitespace).
    if (
      chosen === null &&
      wrapper.kind === 'angle' &&
      stopKind === 'closer' &&
      scanLimit < len &&
      input[scanLimit] === '>'
    ) {
      let outerLimit = len;
      let outerStopKind: 'hard' | 'closer' | 'space-or-eof' = 'space-or-eof';
      let sawOpenAngle = false;
      for (let i = scanLimit + 1; i < len; i++) {
        const ch = input[i]!;
        if (ch === '/' || ch === '?' || ch === '#') {
          outerLimit = i;
          outerStopKind = 'hard';
          break;
        }
        if (isUriWhitespace(input.charCodeAt(i))) {
          outerLimit = i;
          break;
        }
        if (ch === '<') {
          sawOpenAngle = true;
          outerLimit = i;
          break;
        }
        if (ch === '>') {
          outerLimit = i;
          outerStopKind = 'closer';
          break;
        }
      }

      if (!sawOpenAngle) {
        let hasOuterCloseAngle = outerStopKind === 'closer';
        if (!hasOuterCloseAngle && outerStopKind === 'hard') {
          for (let i = outerLimit; i < len; i++) {
            const ch = input[i]!;
            if (isUriWhitespace(input.charCodeAt(i)) || ch === '<') {
              break;
            }
            if (ch === '>') {
              hasOuterCloseAngle = true;
              break;
            }
          }
        }
        if (hasOuterCloseAngle) {
          chosen = scanAtCandidates(
            input,
            authorityStart,
            outerLimit,
            outerStopKind,
            opener,
            false,
          );
        }
      }
    }

    // Disambiguate a mid-token credential-less `<host>[:digits]` prefix from a credentialed URI
    // whose password begins with digits (`postgres://admin:12345,k=SECRET@db:5432/prod`,
    // `postgres://admin:12345\nSECRET@db:5432/prod`, `postgres://user.name:12345,SECRET@db.internal`)
    // while keeping credential-less web URIs adjacent to emails untouched
    // (`https://example.com:8443,alice@example.com`, `{"msg":"https://example.com:8443\nalice@example.com"}`).
    if (credLessValid && chosen !== null) {
      const schemeLower = input.slice(schemeStart, colonSlashIdx).toLowerCase();
      const isWebScheme = WEB_URI_SCHEMES.has(schemeLower);
      const credLessHasValidTcpPort =
        credLess.hasPort && isValidTcpPort(input, credLess.hostEnd + 1, credLess.end);
      const credLessAtJsonOrHardBoundary =
        ((wrapper.kind !== 'none' || isWebScheme) &&
          isJsonControlOrWhitespaceEscapeAt(input, credLess.end)) ||
        (wrapper.kind === 'none' &&
          isHardFieldBoundary(
            input,
            credLess.end,
            scanLimit,
            opener,
            tokenEndsWithMatchingBracket,
          ));

      if (credLessAtJsonOrHardBoundary) {
        const strongLaterAuthority =
          chosen.hasPort ||
          chosen.isIpv6 ||
          !credLessIsNetworkHost ||
          (credLess.hasPort && !credLessHasValidTcpPort);
        if (!strongLaterAuthority) {
          searchFrom = credLess.end;
          continue;
        }
      } else if (credLess.hasPort && wrapper.kind === 'none') {
        const delimCh = input[credLess.end]!;
        const isUnwrappedQuoteOrOpenAngle = delimCh === "'" || delimCh === '"' || delimCh === '<';
        const hasStrongAuthorityEvidence =
          chosen.reachesHardDelimiter ||
          chosen.hasPort ||
          chosen.isIpv6 ||
          tokenEndsWithMatchingBracket ||
          isUnwrappedQuoteOrOpenAngle ||
          !credLessIsNetworkHost ||
          !credLessHasValidTcpPort ||
          !isWebScheme;
        if (!hasStrongAuthorityEvidence) {
          searchFrom = credLess.end;
          continue;
        }
      }
    }

    if (chosen !== null) {
      if (chunks === null) {
        chunks = [];
      }
      chunks.push(input.slice(lastEmit, authorityStart), '[REDACTED]');
      lastEmit = chosen.atIdx;
      searchFrom = chosen.end;
    } else {
      searchFrom = credLessValid ? credLess.end : authorityStart;
    }
  }

  if (chunks === null) {
    return input;
  }
  chunks.push(input.slice(lastEmit));
  return chunks.join('');
}

function redactSecretsAndUrlCredentials(input: string, secrets: string[]): string {
  let out = input;
  for (const secret of secrets) {
    if (secret && secret.length > 0) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  if (out.includes('://')) {
    out = redactUrlCredentials(out);
  }
  if (out.toLowerCase().includes('password')) {
    out = redactLibpqPasswordParams(out);
  }
  return out;
}

const FAILING_ROW_PREFIX_RE = /^(?:Partition key of the\s{1,8})?Failing row contains\s{0,8}\(/i;
const DETAIL_KEY_START_RE = /^Key\s{1,8}\(/i;
const PG_DETAIL_TABLE_IDENT_RE =
  '(?:(?:"(?:[^"\\n]|""){1,128}"|[a-zA-Z_][a-zA-Z0-9_$]{0,62})\\.)?"(?:[^"\\n]|""){1,128}"';
const DETAIL_KEY_SAFE_SUFFIX_RE = new RegExp(
  `\\)\\s{1,8}(already exists\\.|is not present in table ${PG_DETAIL_TABLE_IDENT_RE}\\.|is still referenced from table ${PG_DETAIL_TABLE_IDENT_RE}\\.)$`,
  'i',
);
const PG_SAFE_ECHO_DETAIL_TABLE_SUFFIX_RE =
  /^(?:(?:is not present in|is still referenced from) table )(?:(?:"[a-zA-Z_][a-zA-Z0-9_$]{0,62}"|[a-zA-Z_][a-zA-Z0-9_$]{0,62})\.)?"[a-zA-Z_][a-zA-Z0-9_$]{0,62}"\.$/i;
const DETAIL_KEY_DUPLICATED_SUFFIX_RE = /\)\s{1,8}is duplicated\.$/i;
const CONTEXT_JSON_DATA_PREFIX_RE = /^JSON data,\s{0,4}line\s{1,4}\d{1,12}:\s{0,8}/;

// Type/enum-named PostgreSQL prefixes whose identifier is scanned linearly with scanPgTypeName()
// so valid double-quoted identifiers containing colons or escaped quotes (e.g. `"ns:mytype"`) match safely.
const PG_TYPED_TRAILING_QUOTED_INTRO_RES: readonly RegExp[] = [
  /^invalid input syntax for(?:\s{1,4}type)?\s{1,4}/i,
  /^invalid input value for enum\s{1,4}/i,
  /^value too long for type\s{1,4}/i,
];
const PG_COLON_OPEN_QUOTE_RE = /^:\s{0,8}"/;

// Anchored, bounded prefixes for PostgreSQL messages whose trailing double-quoted literal echoes user data.
// Each regex is evaluated only on the first MAX_BODY_PREFIX_CHARS of the message body (strictly O(1)).
const PG_TRAILING_QUOTED_PREFIX_RES: readonly RegExp[] = [
  /^(?:date(?:\/time)?|timestamp|time|interval)(?:\s{1,4}field)?\s{1,4}(?:value\s{1,4})?out of range:\s{0,8}"/i,
  /^time\s{1,4}zone\s{1,4}displacement\s{1,4}out of range:\s{0,8}"/i,
  /^invalid\s{1,4}time\s{1,4}zone\s{1,4}displacement\s{1,4}value:\s{0,8}"/i,
  /^unrecognized\s{1,4}time\s{1,4}zone\s{1,4}name:?\s{0,8}"/i,
  /^malformed\s{1,4}(?:array|record|range|multirange)\s{1,4}literal:\s{0,8}"/i,
  /^syntax error in\s{1,4}(?:tsquery|tsvector):\s{0,8}"/i,
  /^no\s{1,4}operand\s{1,4}in\s{1,4}tsquery:\s{0,8}"/i,
  /^there\s{1,4}is\s{1,4}no\s{1,4}escaped\s{1,4}character:\s{0,8}"/i,
  /^(?:word\s{1,4}is\s{1,4}too\s{1,4}long|value\s{1,4}is\s{1,4}too\s{1,4}big)\s{1,4}in\s{1,4}(?:tsquery|tsvector):\s{0,8}"/i,
  /^wrong\s{1,4}position\s{1,4}info\s{1,4}in\s{1,4}tsvector:\s{0,8}"/i,
  /^path\s{1,4}element\s{1,4}at\s{1,4}position\s{1,4}\d{1,12}\s{1,4}is\s{1,4}not\s{1,4}an\s{1,4}integer:\s{0,8}"/i,
  /^JSON\s{1,4}object\s{1,4}does\s{1,4}not\s{1,4}contain\s{1,4}key\s{1,4}"/i,
  /^duplicate\s{1,4}JSON\s{1,4}object\s{1,4}key\s{1,4}value:\s{0,8}"/i,
  /^(?:datetime|date|time(?:_tz)?|timestamp(?:_tz)?)\s{1,4}format\s{1,4}is\s{1,4}not\s{1,4}recognized:\s{0,8}"/i,
  /^invalid\s{1,4}datetime\s{1,4}format\s{1,4}separator:\s{0,8}"/i,
  /^specifying\s{1,4}both\s{1,4}host\s{1,4}name\s{1,4}and\s{1,4}CIDR\s{1,4}mask\s{1,4}is\s{1,4}invalid:\s{0,8}"/i,
  /^invalid\s{1,4}octet\s{1,4}value\s{1,4}in\s{1,4}"macaddr8?"\s{1,4}value:\s{0,8}"/i,
  /^invalid\s{1,4}mask\s{1,4}length(?:\s{1,4}(?:value|syntax|literal|input))?:\s{0,8}"/i,
  /^invalid\s{1,4}(?:cidr|inet|macaddr8?|uuid|bytea|json|xml|money|bit|numeric|integer|boolean)\s{1,4}(?:value|syntax|literal|input):\s{0,8}"/i,
  /^invalid\s{1,4}(?:hexadecimal|octal|binary)\s{1,4}digit:\s{0,8}"/i,
  /^invalid\s{1,4}type\s{1,4}name:?\s{1,4}"/i,
  /^invalid\s{1,4}(?:(?:source|destination)\s{1,4})?encoding\s{1,4}name:?\s{0,8}"/i,
  /^unrecognized\s{1,4}encoding:\s{0,8}"/i,
  /^unrecognized\s{1,4}key\s{1,4}word:\s{0,8}"/i,
  /^could\s{1,4}not\s{1,4}find\s{1,4}jsonpath\s{1,4}variable\s{1,4}"/i,
  /^unrecognized\s{1,4}headline\s{1,4}parameter:\s{0,8}"/i,
  /^invalid\s{1,4}size:\s{0,8}"/i,
  /^invalid\s{1,4}value\s{1,4}for\s{1,4}parameter\s{1,4}"(?:[^"\n]|""){1,128}":\s{0,8}"/i,
  /^Expected\s{1,4}[^\n]{1,128}?,\s{0,4}but found\s{1,4}"/i,
  /^(?:syntax error|trailing junk after [^:\n]{1,128}|unterminated [^\n":]{1,64}|invalid Unicode (?:escape[^\n":]{0,64}|surrogate\s{1,4}pair)|invalid\s{1,4}(?:hexadecimal|octal|binary)\s{1,4}integer)\s{1,4}at or near\s{1,4}"/i,
  /^(?:unrecognized|invalid)\s{1,4}unit:?\s{0,8}"/i,
  /^string\s{1,4}is\s{1,4}not\s{1,4}a\s{1,4}valid\s{1,4}identifier:\s{0,8}"/i,
  /^unrecognized\s{1,4}privilege\s{1,4}type:?\s{0,8}"/i,
  /^invalid\s{1,4}snapshot\s{1,4}identifier:\s{0,8}"/i,
  /^unrecognized\s{1,4}exception\s{1,4}condition\s{1,4}"/i,
];

// Anchored prefixes for PostgreSQL messages whose trailing unquoted value echoes user input.
const PG_TRAILING_UNQUOTED_PREFIX_RES: readonly RegExp[] = [
  /^improper\s{1,4}(?:qualified|relation|column|type)\s{1,4}name\s{1,4}\(too\s{1,4}many\s{1,4}dotted\s{1,4}names\):\s{0,8}/i,
  /^invalid\s{1,4}byte\s{1,4}sequence\s{1,4}for\s{1,4}encoding\s{1,4}"[^"\n]{1,64}":\s{0,8}/i,
  /^invalid\s{1,4}normalization\s{1,4}form:\s{0,8}/i,
];

// Anchored bounded patterns for PostgreSQL untranslatable character byte-sequence errors
// (`character with byte sequence 0x... in encoding "<src>" has no equivalent in encoding "<dst>"`).
const PG_UNTRANSLATABLE_CHAR_PREFIX_RE =
  /^character\s{1,4}with\s{1,4}byte\s{1,4}sequence\s{1,4}/i;
const PG_UNTRANSLATABLE_CHAR_FULL_RE =
  /^(character\s{1,4}with\s{1,4}byte\s{1,4}sequence\s{1,4})(?:0x[0-9a-fA-F]{1,8}(?:\s{1,4}0x[0-9a-fA-F]{1,8}){0,15})(\s{1,4}in\s{1,4}encoding\s{1,4}"[A-Za-z0-9_.-]{1,64}"\s{1,4}has\s{1,4}no\s{1,4}equivalent\s{1,4}in\s{1,4}encoding\s{1,4}"[A-Za-z0-9_.-]{1,64}"\.?)\s*$/i;

// Anchored prefixes for PostgreSQL messages where a quoted user literal precedes a fixed clause.
// Suffix matching uses linear lastIndexOf() plus strict end-of-line suffix validation so multiline values
// containing embedded quotes/needles (e.g. `" for `) cannot misfire and leak trailing user data.
interface InlineQuotedPattern {
  prefixRe: RegExp;
  quoteChar?: '"' | "'";
  suffixNeedles: readonly string[];
  validSuffixRe: RegExp;
  detailOnly?: boolean;
  requireSuffixOrLaterClose?: boolean;
}

const PG_INLINE_QUOTED_IDENT_RE = '"(?:[^"\\n]|""){1,128}"';
const PG_INLINE_UNQUOTED_IDENT_RE = '[a-zA-Z_][a-zA-Z0-9_$]{0,62}';
const PG_BUILTIN_MULTIWORD_TYPE_RE =
  '(?:double precision|(?:character|bit) varying|time(?:stamp)?(?:\\(\\d{1,6}\\))? with(?:out)? time zone)';
const PG_INLINE_TYPE_EXPR_RE =
  `(?:${PG_BUILTIN_MULTIWORD_TYPE_RE}|${PG_INLINE_QUOTED_IDENT_RE}(?:\\.(?:${PG_INLINE_QUOTED_IDENT_RE}|${PG_INLINE_UNQUOTED_IDENT_RE}))?|${PG_INLINE_UNQUOTED_IDENT_RE}(?:\\.(?:${PG_INLINE_QUOTED_IDENT_RE}|${PG_INLINE_UNQUOTED_IDENT_RE}))?)(?:\\(\\d{1,6}(?:,\\s?\\d{1,6})?\\))?(?:\\[\\])?`;
const PG_INLINE_VALUE_SUFFIX_RE = new RegExp(
  `^" is (?:out of range|too long) for type ${PG_INLINE_TYPE_EXPR_RE}\\.?$`,
);

const PG_INLINE_QUOTED_PATTERNS: readonly InlineQuotedPattern[] = [
  {
    prefixRe: /^invalid value\s{1,4}"/i,
    suffixNeedles: ['" for "'],
    validSuffixRe: /^" for "[A-Za-z0-9_.:,+/-]{1,32}"\.?$/,
  },
  {
    prefixRe: /^value\s{1,4}"/i,
    suffixNeedles: ['" is out of range for type', '" is too long for type'],
    validSuffixRe: PG_INLINE_VALUE_SUFFIX_RE,
  },
  {
    prefixRe: /^"/,
    suffixNeedles: ['" is out of range for type', '" is too long for type'],
    validSuffixRe: PG_INLINE_VALUE_SUFFIX_RE,
    requireSuffixOrLaterClose: true,
  },
  {
    prefixRe: /^"/,
    suffixNeedles: ['" is not a valid binary digit', '" is not a valid hexadecimal digit'],
    validSuffixRe: /^" is not a valid (?:binary|hexadecimal) digit\.?$/i,
    requireSuffixOrLaterClose: true,
  },
  {
    prefixRe:
      /^column\s{1,4}name\s{1,4}mismatch\s{1,4}in\s{1,4}header\s{1,4}line\s{1,4}field\s{1,4}\d{1,12}:\s{0,8}got\s{1,4}"/i,
    suffixNeedles: ['", expected "'],
    validSuffixRe: new RegExp(`^", expected ${PG_INLINE_QUOTED_IDENT_RE}\\.?$`),
  },
  {
    prefixRe:
      /^column\s{1,4}name\s{1,4}mismatch\s{1,4}in\s{1,4}header\s{1,4}line\s{1,4}field\s{1,4}\d{1,12}:\s{0,8}got\s{1,4}null\s{1,4}value\s{1,4}\("/i,
    suffixNeedles: ['"), expected "'],
    validSuffixRe: new RegExp(`^"\\), expected ${PG_INLINE_QUOTED_IDENT_RE}\\.?$`),
  },
  {
    prefixRe: /^argument\s{1,4}"/i,
    suffixNeedles: ['" of jsonpath item method .'],
    validSuffixRe: new RegExp(
      `^" of jsonpath item method \\.[a-zA-Z_][a-zA-Z0-9_]{0,62}\\(\\) is invalid for type ${PG_INLINE_TYPE_EXPR_RE}\\.?$`,
      'i',
    ),
  },
  {
    prefixRe: /^unit\s{1,4}"/i,
    suffixNeedles: ['" not recognized for type ', '" not supported for type '],
    validSuffixRe: new RegExp(
      `^" not (?:recognized|supported) for type ${PG_INLINE_TYPE_EXPR_RE}\\.?$`,
      'i',
    ),
  },
  {
    prefixRe:
      /^(?:(?:timestamp|time)(?:\s{1,4}with(?:out)?\s{1,4}time\s{1,4}zone)?|interval|date)\s{1,4}units\s{1,4}"/i,
    suffixNeedles: ['" not recognized', '" not supported'],
    validSuffixRe: /^" not (?:recognized|supported)\.?$/i,
  },
  {
    prefixRe: /^numeric\s{1,4}time\s{1,4}zone\s{1,4}"/i,
    suffixNeedles: ['" out of range'],
    validSuffixRe: /^" out of range\.?$/i,
  },
  {
    prefixRe: /^interval\s{1,4}time\s{1,4}zone\s{1,4}"/i,
    suffixNeedles: ['" must be finite', '" must not include months or days'],
    validSuffixRe: /^" must (?:be finite|not include months or days)\.?$/i,
  },
  {
    prefixRe: /^time zone\s{1,4}"/i,
    suffixNeedles: ['" not recognized'],
    validSuffixRe: /^" not recognized\.?$/i,
  },
  {
    prefixRe: /^time\s{1,4}zone\s{1,4}abbreviation\s{1,4}"/i,
    suffixNeedles: ['" is not used in time zone ', '" is not recognized'],
    validSuffixRe: /^" is not (?:used in time zone "[^"\n]{1,64}"|recognized)\.?$/i,
  },
  {
    prefixRe: /^date\/time\s{1,4}value\s{1,4}"/i,
    suffixNeedles: ['" is no longer supported'],
    validSuffixRe: /^" is no longer supported\.?$/i,
  },
  {
    prefixRe: /^invalid\s{1,4}symbol\s{1,4}"/i,
    suffixNeedles: ['" found while decoding base64 sequence'],
    validSuffixRe: /^" found while decoding base64 sequence\.?$/i,
  },
  {
    prefixRe: /^COPY\s{1,4}(?:format|ON_ERROR|LOG_VERBOSITY)\s{1,4}"/i,
    suffixNeedles: ['" not recognized'],
    validSuffixRe: /^" not recognized\.?$/i,
  },
  {
    prefixRe: /^syntax\s{1,4}error\s{1,4}near\s{1,4}'/i,
    quoteChar: "'",
    suffixNeedles: ["' at position "],
    validSuffixRe: /^' at position \d{1,12}\.?$/i,
  },
  {
    prefixRe: /^Token\s{1,4}"/i,
    suffixNeedles: ['" is invalid'],
    validSuffixRe: /^" is invalid\.?$/i,
    detailOnly: true,
  },
  {
    prefixRe: /^Character\s{1,4}"/i,
    suffixNeedles: ['" must be escaped'],
    validSuffixRe: /^" must be escaped\.?$/i,
    detailOnly: true,
  },
];

type ParsedPgLine =
  | { kind: 'stmt'; header: string; remainder: string; isCommandWas: boolean }
  | { kind: 'diagnostic'; prefix: string; tag: string; body: string }
  | { kind: 'other' };

type RedactedBlockKind = 'none' | 'normal' | 'fail-closed-detail' | 'fail-closed-context';

interface FailingRowTupleState {
  parenDepth: number;
}

type AwaitingBlockClose =
  | { kind: 'failing-row'; state: FailingRowTupleState; closeUntilIdx: number }
  | { kind: 'detail-key'; closeUntilIdx: number }
  | {
      kind: 'copy-quote';
      quoteCount: number;
      endedWithQuoteOnOpenLine: boolean;
      closeUntilIdx: number;
    }
  | { kind: 'trailing-quote'; closeUntilIdx: number }
  | {
      kind: 'inline-pattern';
      pattern: InlineQuotedPattern;
      patternIndex: number;
      closeUntilIdx: number;
    }
  | null;

type ClosedBlockHint =
  | { kind: 'failing-row'; state: FailingRowTupleState }
  | { kind: 'detail-key' }
  | { kind: 'copy-quote'; quoteCount: number; endedWithQuoteOnOpenLine: boolean }
  | { kind: 'trailing-quote' }
  | { kind: 'inline-pattern'; pattern: InlineQuotedPattern; patternIndex: number };

interface SqlLiteralState {
  inSingleQuote: boolean;
  inEscapeString: boolean;
  pendingEscapeQuoteContinue: boolean;
  inDoubleQuote: boolean;
  dollarTag: string | null;
  blockCommentDepth: number;
}

interface DualSqlLiteralState {
  std: SqlLiteralState;
  legacy: SqlLiteralState;
}

function createSqlLiteralState(): SqlLiteralState {
  return {
    inSingleQuote: false,
    inEscapeString: false,
    pendingEscapeQuoteContinue: false,
    inDoubleQuote: false,
    dollarTag: null,
    blockCommentDepth: 0,
  };
}

function createDualSqlLiteralState(): DualSqlLiteralState {
  return {
    std: createSqlLiteralState(),
    legacy: createSqlLiteralState(),
  };
}

function isInsideSqlLiteralOrComment(state: SqlLiteralState): boolean {
  return (
    state.inSingleQuote ||
    state.inDoubleQuote ||
    state.dollarTag !== null ||
    state.blockCommentDepth > 0
  );
}

function isPgIdentStart(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f ||
    code >= 0x80
  );
}

function isPgIdentCont(code: number): boolean {
  return isPgIdentStart(code) || (code >= 0x30 && code <= 0x39) || code === 0x24;
}

function isDolqStart(code: number): boolean {
  return isPgIdentStart(code);
}

function isDolqCont(code: number): boolean {
  return isDolqStart(code) || (code >= 0x30 && code <= 0x39);
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiHexDigit(code: number): boolean {
  return (
    isAsciiDigit(code) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function matchDollarQuoteTag(
  line: string,
  start: number,
): { tag: string; end: number } | { tag: null; advanceTo: number } {
  if (line[start] !== '$') {
    return { tag: null, advanceTo: start + 1 };
  }
  const len = line.length;
  let i = start + 1;
  if (i < len && line[i] === '$') {
    return { tag: '$$', end: i + 1 };
  }
  if (i < len && isDolqStart(line.charCodeAt(i))) {
    i++;
    while (i < len && isDolqCont(line.charCodeAt(i))) {
      i++;
    }
    if (i < len && line[i] === '$') {
      return { tag: line.slice(start, i + 1), end: i + 1 };
    }
    return { tag: null, advanceTo: i };
  }
  return { tag: null, advanceTo: start + 1 };
}

/**
 * Linear O(line.length) tracker for PostgreSQL SQL string literals ('...', E'...', $tag$...$tag$),
 * double-quoted identifiers ("..." with "" escaping), and nested block comments inside
 * `Command was:` / `STATEMENT:` / `LINE N:` / `QUERY:` blocks so embedded log headers inside
 * SQL values cannot prematurely exit redaction.
 *
 * When `legacyEscapeStrings` is true (modeling `standard_conforming_strings = off`), backslashes
 * inside plain `'...'` literals escape the following character (e.g. `\'`).
 */
function advanceSqlLiteralState(
  line: string,
  state: SqlLiteralState,
  legacyEscapeStrings = false,
): void {
  const len = line.length;
  let i = 0;
  let xeContinue: 'none' | 'need-newline' | 'ready' = state.pendingEscapeQuoteContinue
    ? 'ready'
    : 'none';

  while (i < len) {
    if (state.blockCommentDepth > 0) {
      if (line[i] === '/' && line[i + 1] === '*') {
        state.blockCommentDepth++;
        i += 2;
        continue;
      }
      if (line[i] === '*' && line[i + 1] === '/') {
        state.blockCommentDepth--;
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (state.dollarTag !== null) {
      const closeIdx = line.indexOf(state.dollarTag, i);
      if (closeIdx === -1) {
        i = len;
        continue;
      }
      i = closeIdx + state.dollarTag.length;
      state.dollarTag = null;
      continue;
    }

    if (state.inDoubleQuote) {
      if (line[i] === '"') {
        if (line[i + 1] === '"') {
          i += 2;
          continue;
        }
        state.inDoubleQuote = false;
        i++;
        continue;
      }
      i++;
      continue;
    }

    if (state.inSingleQuote) {
      if ((state.inEscapeString || legacyEscapeStrings) && line[i] === '\\') {
        i += 2;
        continue;
      }
      if (line[i] === "'") {
        if (line[i + 1] === "'") {
          i += 2;
          continue;
        }
        const wasEscapeString = state.inEscapeString;
        state.inSingleQuote = false;
        state.inEscapeString = false;
        xeContinue = wasEscapeString ? 'need-newline' : 'none';
        i++;
        continue;
      }
      i++;
      continue;
    }

    // Outside quotes and comments
    const ch = line[i]!;
    const code = line.charCodeAt(i);
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      i++;
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      if (xeContinue === 'need-newline') {
        xeContinue = 'ready';
      }
      i++;
      continue;
    }
    if (ch === '-' && line[i + 1] === '-') {
      // Single-line SQL comment runs to end of line and is part of PG horiz_whitespace
      state.pendingEscapeQuoteContinue =
        !isInsideSqlLiteralOrComment(state) && xeContinue !== 'none';
      return;
    }
    if (ch === '/' && line[i + 1] === '*') {
      xeContinue = 'none';
      state.blockCommentDepth = 1;
      i += 2;
      continue;
    }
    if (ch === "'") {
      state.inSingleQuote = true;
      state.inEscapeString = xeContinue === 'ready';
      xeContinue = 'none';
      i++;
      continue;
    }
    if (ch === '"') {
      xeContinue = 'none';
      state.inDoubleQuote = true;
      i++;
      continue;
    }
    if (ch === '$') {
      xeContinue = 'none';
      const tagMatch = matchDollarQuoteTag(line, i);
      if (tagMatch.tag !== null) {
        state.dollarTag = tagMatch.tag;
        i = tagMatch.end;
      } else {
        i = tagMatch.advanceTo;
      }
      continue;
    }
    // Numeric literals (including trailing identifier characters like `1e`, `1.e`, `0x1e`
    // that PG lexes as numeric/numericfail rather than an `<xe>` prefix, while leaving `$`
    // unconsumed so `1$$...$$` still enters dollar-quoted string state).
    if (
      isAsciiDigit(code) ||
      (ch === '.' && i + 1 < len && isAsciiDigit(line.charCodeAt(i + 1)))
    ) {
      xeContinue = 'none';
      if (ch === '0' && i + 2 < len) {
        const next = line[i + 1];
        const afterNext = line.charCodeAt(i + 2);
        if ((next === 'x' || next === 'X') && isAsciiHexDigit(afterNext)) {
          i += 2;
          while (i < len && (isAsciiHexDigit(line.charCodeAt(i)) || line[i] === '_')) {
            i++;
          }
          if (i < len && isPgIdentStart(line.charCodeAt(i))) {
            i++;
            while (i < len && isPgIdentCont(line.charCodeAt(i))) {
              i++;
            }
          }
          continue;
        }
        if ((next === 'o' || next === 'O') && afterNext >= 0x30 && afterNext <= 0x37) {
          i += 2;
          while (
            i < len &&
            ((line.charCodeAt(i) >= 0x30 && line.charCodeAt(i) <= 0x37) || line[i] === '_')
          ) {
            i++;
          }
          if (i < len && isPgIdentStart(line.charCodeAt(i))) {
            i++;
            while (i < len && isPgIdentCont(line.charCodeAt(i))) {
              i++;
            }
          }
          continue;
        }
        if ((next === 'b' || next === 'B') && (afterNext === 0x30 || afterNext === 0x31)) {
          i += 2;
          while (i < len && (line[i] === '0' || line[i] === '1' || line[i] === '_')) {
            i++;
          }
          if (i < len && isPgIdentStart(line.charCodeAt(i))) {
            i++;
            while (i < len && isPgIdentCont(line.charCodeAt(i))) {
              i++;
            }
          }
          continue;
        }
      }

      if (ch === '.') {
        i++;
        while (i < len && (isAsciiDigit(line.charCodeAt(i)) || line[i] === '_')) {
          i++;
        }
      } else {
        while (i < len && (isAsciiDigit(line.charCodeAt(i)) || line[i] === '_')) {
          i++;
        }
        if (i < len && line[i] === '.' && line[i + 1] !== '.') {
          i++;
          while (i < len && (isAsciiDigit(line.charCodeAt(i)) || line[i] === '_')) {
            i++;
          }
        }
      }

      if (i < len && (line[i] === 'e' || line[i] === 'E')) {
        let expPos = i + 1;
        if (expPos < len && (line[expPos] === '+' || line[expPos] === '-')) {
          expPos++;
        }
        if (expPos < len && isAsciiDigit(line.charCodeAt(expPos))) {
          i = expPos;
          while (i < len && (isAsciiDigit(line.charCodeAt(i)) || line[i] === '_')) {
            i++;
          }
        }
      }

      if (i < len && isPgIdentStart(line.charCodeAt(i))) {
        i++;
        while (i < len && isPgIdentCont(line.charCodeAt(i))) {
          i++;
        }
      }
      continue;
    }
    // Consume whole unquoted PG identifiers atomically (including `$` and non-ASCII >= 0x80)
    // so `a$$`/`a$x$` never enter dollar-quote state and `äe'...'`/`col_e'...'` never enter `<xe>`.
    if (isPgIdentStart(code)) {
      xeContinue = 'none';
      const start = i;
      i++;
      while (i < len && isPgIdentCont(line.charCodeAt(i))) {
        i++;
      }
      if (i - start === 1 && (ch === 'E' || ch === 'e') && i < len && line[i] === "'") {
        state.inSingleQuote = true;
        state.inEscapeString = true;
        i++;
      }
      continue;
    }
    xeContinue = 'none';
    i++;
  }

  state.pendingEscapeQuoteContinue =
    !isInsideSqlLiteralOrComment(state) && xeContinue !== 'none';
}

function advanceDualSqlState(line: string, dual: DualSqlLiteralState): void {
  // Always advance BOTH standard (`standard_conforming_strings = on`) and legacy
  // (`standard_conforming_strings = off`) state machines strictly independently.
  // Never overwrite or reset one mode based on the other; single-sided ambiguity
  // remains fail-closed until a strong trusted tool boundary is reached.
  advanceSqlLiteralState(line, dual.std, false);
  advanceSqlLiteralState(line, dual.legacy, true);
}

function isStrongTrustedToolBoundary(head: string): boolean {
  return (
    PG_SAFE_FAIL_CLOSED_PG_RESTORE_RE.test(head) ||
    PG_STRICT_PG_RESTORE_QUERY_ERROR_RE.test(head) ||
    PG_STRICT_PSQL_ERROR_RE.test(head)
  );
}

/**
 * Tracks parenthesis depth across a multiline `DETAIL:  Failing row contains (...).`
 * tuple so embedded `(a).` inside row values cannot prematurely close the redacted block,
 * while plain unquoted apostrophes/quotes in PostgreSQL tuple output (e.g. `rock 'n roll`,
 * `'90s music`) close cleanly on line 1 without locking subsequent diagnostics.
 */
function advanceFailingRowTupleState(text: string, state: FailingRowTupleState): boolean {
  const trimmed = text.trimEnd();
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '(') {
      state.parenDepth++;
    } else if (ch === ')' && state.parenDepth > 0) {
      state.parenDepth--;
    }
  }

  return state.parenDepth === 0 && trimmed.endsWith(').');
}

function countChar(text: string, target: string): number {
  let count = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === target) {
      count++;
    }
  }
  return count;
}

function matchesInlinePatternClosingLine(
  line: string,
  pattern: InlineQuotedPattern,
  lowerLine?: string,
): boolean {
  const quoteChar = pattern.quoteChar ?? '"';
  if (!line.includes(quoteChar)) {
    return false;
  }
  const lower = lowerLine ?? line.toLowerCase();
  let suffixStartIdx = -1;
  for (const needle of pattern.suffixNeedles) {
    const idx = lower.lastIndexOf(needle);
    if (idx > suffixStartIdx) {
      suffixStartIdx = idx;
    }
  }
  if (suffixStartIdx === -1) {
    return false;
  }
  const candidateWithQuote = line.slice(suffixStartIdx).trimEnd();
  return pattern.validSuffixRe.test(candidateWithQuote);
}

function isAsciiLetter(ch: string | undefined): boolean {
  if (!ch) {
    return false;
  }
  const code = ch.charCodeAt(0);
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

/**
 * Linear O(pathLength) matcher for `psql:<path>:<lineNumber>:` so long filesystem paths
 * exceeding MAX_HEADER_SCAN_CHARS cannot bypass `psql:` prefix detection or redaction.
 * Returns the index immediately after the trailing `:` or -1 if unmatched.
 */
function matchStrictPsqlPrefixEnd(line: string): number {
  if (!line.startsWith('psql:')) {
    return -1;
  }
  const pathEnd = line.indexOf(':', 5);
  if (pathEnd <= 5) {
    return -1;
  }
  const nlIdx = line.indexOf('\n', 5);
  if (nlIdx !== -1 && nlIdx < pathEnd) {
    return -1;
  }
  let i = pathEnd + 1;
  const digitsStart = i;
  while (i < line.length && i - digitsStart < 16) {
    const code = line.charCodeAt(i);
    if (code >= 0x30 && code <= 0x39) {
      i++;
    } else {
      break;
    }
  }
  if (i === digitsStart || line[i] !== ':') {
    return -1;
  }
  return i + 1;
}

function parsePgDiagnosticLine(
  originalLine: string,
  redactedBlockKind: RedactedBlockKind,
): ParsedPgLine {
  // Strictly require column-0 headers (no leading whitespace) so indented continuation
  // lines inside multiline redacted blocks can never exit inRedactedBlock.
  const head = originalLine.slice(0, MAX_HEADER_SCAN_CHARS);
  const strictExit = redactedBlockKind !== 'none';

  const stmtMatch = PG_STMT_TAG_RE.exec(head);
  if (stmtMatch) {
    return {
      kind: 'stmt',
      header: stmtMatch[0],
      remainder: originalLine.slice(stmtMatch[0].length),
      isCommandWas: stmtMatch[0] === 'Command was:',
    };
  }

  let sevRe: RegExp;
  if (redactedBlockKind === 'fail-closed-detail') {
    sevRe = PG_STRICT_POST_DETAIL_SECTION_RE;
  } else if (redactedBlockKind === 'fail-closed-context') {
    sevRe = PG_STRICT_POST_CONTEXT_SECTION_RE;
  } else if (strictExit) {
    sevRe = PG_STRICT_SEVERITY_TAG_RE;
  } else {
    sevRe = PG_SEVERITY_TAG_RE;
  }
  const sevMatch = sevRe.exec(head);
  if (sevMatch) {
    const tag = sevMatch[1] ?? '';
    const prefixEnd = sevMatch[0].length;
    return {
      kind: 'diagnostic',
      prefix: originalLine.slice(0, prefixEnd),
      tag,
      body: originalLine.slice(prefixEnd),
    };
  }

  const psqlPrefixEnd = matchStrictPsqlPrefixEnd(originalLine);
  const matchesTool =
    redactedBlockKind === 'fail-closed-detail' || redactedBlockKind === 'fail-closed-context'
      ? PG_SAFE_FAIL_CLOSED_PG_RESTORE_RE.test(head) ||
        PG_STRICT_PSQL_ERROR_RE.test(head) ||
        PG_STRICT_PG_RESTORE_QUERY_ERROR_RE.test(head)
      : strictExit
        ? psqlPrefixEnd !== -1 || PG_STRICT_PG_RESTORE_RE.test(head)
        : PG_TOOL_PREFIX_RE.test(head);

  if (matchesTool) {
    let fallback: { prefixEnd: number; tag: string } | null = null;
    // For `psql:<path>:<line>:`, start scanning directly after the line-number colon so
    // arbitrarily long file paths (>512 chars) never truncate nested severity/statement tags.
    const scanStart = psqlPrefixEnd !== -1 ? psqlPrefixEnd - 1 : 0;
    const scanWindow = originalLine.slice(scanStart, scanStart + MAX_HEADER_SCAN_CHARS);
    let i = psqlPrefixEnd !== -1 ? 0 : scanWindow.indexOf(':');

    // Scan across the bounded header window (<= 512 chars), skipping colons inside closed
    // double-quoted identifiers (e.g. table "a:b:c:d:e:f:g:h") so >8 colons never truncate.
    while (i !== -1 && i < scanWindow.length) {
      let afterColon = i + 1;
      while (
        afterColon < scanWindow.length &&
        (scanWindow[afterColon] === ' ' || scanWindow[afterColon] === '\t')
      ) {
        afterColon++;
      }

      if (isAsciiLetter(scanWindow[afterColon])) {
        const sub = scanWindow.slice(afterColon);

        const nestedStmt = PG_STMT_TAG_RE.exec(sub);
        if (nestedStmt) {
          const headerEnd = scanStart + afterColon + nestedStmt[0].length;
          return {
            kind: 'stmt',
            header: originalLine.slice(0, headerEnd),
            remainder: originalLine.slice(headerEnd),
            isCommandWas: nestedStmt[0] === 'Command was:',
          };
        }

        const nestedSev = PG_TOOL_NESTED_SEV_RE.exec(sub);
        if (nestedSev) {
          const rawTag = nestedSev[1] ?? '';
          const upperTag = rawTag.toUpperCase();
          const prefixEnd = scanStart + afterColon + nestedSev[0].length;
          // Prefer an inner uppercase PostgreSQL severity tag (e.g. `pg_restore: error: ...: ERROR: ...`)
          if (rawTag === upperTag) {
            return {
              kind: 'diagnostic',
              prefix: originalLine.slice(0, prefixEnd),
              tag: upperTag,
              body: originalLine.slice(prefixEnd),
            };
          }
          if (!fallback) {
            fallback = { prefixEnd, tag: upperTag };
          }
        }
      }

      // Advance linearly to next colon outside closed double-quoted identifier spans.
      let nextColon = -1;
      for (let j = afterColon; j < scanWindow.length; j++) {
        const ch = scanWindow[j];
        if (ch === '"') {
          const quotedEnd = scanPgIdent(scanWindow, j, scanWindow.length - j);
          if (quotedEnd !== -1) {
            j = quotedEnd - 1;
            continue;
          }
        }
        if (ch === ':') {
          nextColon = j;
          break;
        }
      }
      i = nextColon;
    }

    if (fallback) {
      return {
        kind: 'diagnostic',
        prefix: originalLine.slice(0, fallback.prefixEnd),
        tag: fallback.tag,
        body: originalLine.slice(fallback.prefixEnd),
      };
    }

    const prefixEnd = psqlPrefixEnd !== -1 ? psqlPrefixEnd : head.indexOf(':') + 1;
    return {
      kind: 'diagnostic',
      prefix: originalLine.slice(0, prefixEnd),
      tag: 'TOOL',
      body: originalLine.slice(prefixEnd),
    };
  }

  return { kind: 'other' };
}

function findInlineStmtOrTagSplit(originalLine: string): ParsedPgLine | null {
  const scanHead = originalLine.slice(0, MAX_HEADER_SCAN_CHARS);

  // Check indented or inline statement headers (STATEMENT:, QUERY:, Command was:, LINE N:)
  for (const marker of ['STATEMENT:', 'QUERY:', 'Command was:'] as const) {
    let pos = scanHead.indexOf(marker);
    while (pos !== -1) {
      const prevChar = pos > 0 ? scanHead[pos - 1] : ' ';
      if (prevChar === ' ' || prevChar === '\t' || prevChar === ':') {
        const headerEnd = pos + marker.length;
        return {
          kind: 'stmt',
          header: originalLine.slice(0, headerEnd),
          remainder: originalLine.slice(headerEnd),
          isCommandWas: marker === 'Command was:',
        };
      }
      pos = scanHead.indexOf(marker, pos + marker.length);
    }
  }

  const indentedLineMatch = /^([ \t]{1,64}LINE\s{1,8}\d{1,10}:)/.exec(scanHead);
  if (indentedLineMatch) {
    const header = indentedLineMatch[1] ?? '';
    return {
      kind: 'stmt',
      header,
      remainder: originalLine.slice(header.length),
      isCommandWas: false,
    };
  }

  for (const tag of ['DETAIL', 'CONTEXT', 'ERROR', 'FATAL', 'PANIC'] as const) {
    const marker = `${tag}:`;
    let pos = scanHead.indexOf(marker);
    while (pos !== -1) {
      const prevChar = pos > 0 ? scanHead[pos - 1] : ' ';
      if (prevChar === ' ' || prevChar === '\t' || prevChar === ':') {
        let after = pos + marker.length;
        while (after < scanHead.length && (scanHead[after] === ' ' || scanHead[after] === '\t')) {
          after++;
        }
        return {
          kind: 'diagnostic',
          prefix: originalLine.slice(0, after),
          tag,
          body: originalLine.slice(after),
        };
      }
      pos = scanHead.indexOf(marker, pos + marker.length);
    }
  }
  return null;
}

/**
 * Linear-time parser for a single PostgreSQL identifier (unquoted or double-quoted,
 * supporting colons, spaces, and escaped `""` inside quoted identifiers).
 */
function scanPgIdent(str: string, start: number, maxLen = 256): number {
  const limit = Math.min(str.length, start + maxLen);
  if (start >= limit) {
    return -1;
  }

  if (str[start] === '"') {
    let i = start + 1;
    while (i < limit) {
      const ch = str[i];
      if (ch === '\n' || ch === '\r') {
        return -1;
      }
      if (ch === '"') {
        if (i + 1 < limit && str[i + 1] === '"') {
          i += 2;
          continue;
        }
        return i + 1;
      }
      i++;
    }
    return -1;
  }

  let i = start;
  while (i < limit) {
    const ch = str[i] ?? '';
    if (
      ch === ',' ||
      ch === ':' ||
      ch === '.' ||
      ch === '"' ||
      ch === ' ' ||
      ch === '\t' ||
      ch === '\n' ||
      ch === '\r'
    ) {
      break;
    }
    i++;
  }
  return i > start ? i : -1;
}

/**
 * Linear-time scanner for a PostgreSQL type or enum name (unquoted, multi-word built-in,
 * schema-qualified, or double-quoted with colons and escaped `""`, plus optional typmod/array
 * suffixes) immediately preceding `:` in diagnostic messages like
 * `invalid input syntax for type "my:schema"."ns:mytype": "..."`.
 */
function scanPgTypeName(str: string, start: number, maxLen = 320): number {
  const limit = Math.min(str.length, start + maxLen);
  let pos = start;
  if (pos >= limit) {
    return -1;
  }

  if (str[pos] === '"') {
    const end = scanPgIdent(str, pos, limit - pos);
    if (end === -1) {
      return -1;
    }
    pos = end;
    if (pos < limit && str[pos] === '.') {
      pos++;
      const end2 = scanPgIdent(str, pos, limit - pos);
      if (end2 === -1) {
        return -1;
      }
      pos = end2;
    }
  } else {
    while (pos < limit) {
      const ch = str[pos];
      if (ch === ':' || ch === '\n' || ch === '\r') {
        break;
      }
      if (ch === '"') {
        if (pos > start && str[pos - 1] === '.') {
          const end = scanPgIdent(str, pos, limit - pos);
          if (end === -1) {
            return -1;
          }
          pos = end;
          continue;
        }
        return -1;
      }
      pos++;
    }
  }

  // Allow optional typmod / array brackets after quoted type name (e.g. `"ns:t"(10)[]`)
  while (pos < limit) {
    const ch = str[pos];
    if (ch === ':' || ch === '\n' || ch === '\r') {
      break;
    }
    if (ch === '"' || ch === "'") {
      return -1;
    }
    pos++;
  }

  return pos > start ? pos : -1;
}

/**
 * Matches PostgreSQL trailing double-quoted error prefixes on `bodyHead` (strictly O(1)),
 * returning the index of the opening `"` or -1 if unmatched.
 */
function matchTrailingQuotedPrefix(bodyHead: string): number {
  for (const introRe of PG_TYPED_TRAILING_QUOTED_INTRO_RES) {
    const intro = introRe.exec(bodyHead);
    if (intro) {
      const typeEnd = scanPgTypeName(bodyHead, intro[0].length);
      if (typeEnd !== -1) {
        const colonQuote = PG_COLON_OPEN_QUOTE_RE.exec(bodyHead.slice(typeEnd));
        if (colonQuote) {
          return typeEnd + colonQuote[0].length - 1;
        }
      }
    }
  }

  for (const prefixRe of PG_TRAILING_QUOTED_PREFIX_RES) {
    const m = prefixRe.exec(bodyHead);
    if (m) {
      return m[0].length - 1;
    }
  }

  return -1;
}

/**
 * Parses `COPY [schema.]table, line N[, column col]: ` linearly, handling
 * double-quoted PostgreSQL identifiers that contain colons (e.g. `"ns:users"`).
 */
function parseContextCopyPrefix(
  body: string,
): { prefix: string; hasPayload: boolean } | null {
  const scan = body.slice(0, MAX_HEADER_SCAN_CHARS);
  if (!scan.startsWith('COPY ') && !scan.startsWith('COPY\t')) {
    return null;
  }

  let pos = 4;
  while (pos < scan.length && (scan[pos] === ' ' || scan[pos] === '\t')) {
    pos++;
  }

  // Relation identifier (optionally schema-qualified: ident or ident.ident)
  const relEnd = scanPgIdent(scan, pos);
  if (relEnd === -1) {
    return null;
  }
  pos = relEnd;
  if (scan[pos] === '.') {
    const tableEnd = scanPgIdent(scan, pos + 1);
    if (tableEnd === -1) {
      return null;
    }
    pos = tableEnd;
  }

  // `, line <N>`
  const lineMatch = /^,\s{0,8}line\s{1,8}\d{1,12}/.exec(scan.slice(pos));
  if (!lineMatch) {
    return null;
  }
  pos += lineMatch[0].length;

  // Optional `, column <col>`
  const colIntro = /^,\s{0,8}column\s{1,8}/.exec(scan.slice(pos));
  if (colIntro) {
    pos += colIntro[0].length;
    const colEnd = scanPgIdent(scan, pos);
    if (colEnd === -1) {
      return null;
    }
    pos = colEnd;
  }

  // Trailing `: ` followed by row payload
  if (scan[pos] === ':') {
    pos++;
    let ws = 0;
    while (pos < scan.length && (scan[pos] === ' ' || scan[pos] === '\t') && ws < 16) {
      pos++;
      ws++;
    }
    return { prefix: body.slice(0, pos), hasPayload: true };
  }

  // Exact end-of-line without payload (e.g. `COPY public.users, line 4`)
  if (pos === body.trimEnd().length) {
    return { prefix: body.slice(0, pos), hasPayload: false };
  }

  return null;
}

function isDetailKeyNamedSuffixClosingLine(text: string): boolean {
  const trimmed = text.trimEnd();
  const tail =
    trimmed.length > MAX_DETAIL_SUFFIX_TAIL_CHARS
      ? trimmed.slice(trimmed.length - MAX_DETAIL_SUFFIX_TAIL_CHARS)
      : trimmed;
  return DETAIL_KEY_SAFE_SUFFIX_RE.test(tail) || DETAIL_KEY_DUPLICATED_SUFFIX_RE.test(tail);
}

function isDetailKeyClosingLine(text: string): boolean {
  if (isDetailKeyNamedSuffixClosingLine(text)) {
    return true;
  }
  return text.trimEnd().endsWith(').');
}

function isStrictlyBalancedFailingRowTuple(tupleText: string): boolean {
  const trimmed = tupleText.trimEnd();
  if (!trimmed.startsWith('(') || !trimmed.endsWith(').')) {
    return false;
  }
  let depth = 0;
  for (let i = 0; i < trimmed.length - 1; i++) {
    const ch = trimmed[i];
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth < 0) {
        return false;
      }
    }
  }
  return depth === 0;
}

type OpenerKind =
  | 'none'
  | 'failing-row'
  | 'detail-key'
  | 'copy-quote'
  | 'trailing-quote'
  | 'inline-pattern';

interface OpenerClassification {
  kind: OpenerKind;
  inlineIdx: number;
  isCompleteOwnClose: boolean;
  isDetailKeyConflictsClose: boolean;
}

function classifyDiagnosticOpener(tag: string, body: string): OpenerClassification {
  const bodyHead = body.slice(0, MAX_BODY_PREFIX_CHARS);

  if (tag === 'DETAIL') {
    const failingMatch = FAILING_ROW_PREFIX_RE.exec(bodyHead);
    if (failingMatch) {
      const tupleText = body.slice(failingMatch[0].length - 1);
      return {
        kind: 'failing-row',
        inlineIdx: -1,
        isCompleteOwnClose: isStrictlyBalancedFailingRowTuple(tupleText),
        isDetailKeyConflictsClose: false,
      };
    }

    if (DETAIL_KEY_START_RE.test(bodyHead)) {
      const eqParenIdx = body.indexOf(')=(');
      if (eqParenIdx !== -1 && eqParenIdx <= MAX_HEADER_SCAN_CHARS) {
        const rest = body.slice(eqParenIdx + 3);
        const trimmedRest = rest.trimEnd();
        const hasNamedSuffix = isDetailKeyNamedSuffixClosingLine(rest);
        const isConflictsClose =
          !hasNamedSuffix &&
          rest.toLowerCase().includes(') conflicts') &&
          trimmedRest.endsWith(').');
        return {
          kind: 'detail-key',
          inlineIdx: -1,
          isCompleteOwnClose: hasNamedSuffix || isConflictsClose,
          isDetailKeyConflictsClose: isConflictsClose,
        };
      }
    }
  }

  if (tag === 'CONTEXT') {
    const copyParsed = parseContextCopyPrefix(body);
    if (copyParsed && copyParsed.hasPayload) {
      const payload = body.slice(copyParsed.prefix.length);
      if (payload.startsWith('"')) {
        const trimmedPayload = payload.trimEnd();
        const quoteCount = countChar(trimmedPayload, '"');
        const isComplete =
          quoteCount >= 2 && quoteCount % 2 === 0 && trimmedPayload.endsWith('"');
        return {
          kind: 'copy-quote',
          inlineIdx: -1,
          isCompleteOwnClose: isComplete,
          isDetailKeyConflictsClose: false,
        };
      }
    }
  }

  const openQuoteIdx = matchTrailingQuotedPrefix(bodyHead);
  if (openQuoteIdx !== -1) {
    const afterOpenQuote = body.slice(openQuoteIdx + 1).trimEnd();
    return {
      kind: 'trailing-quote',
      inlineIdx: -1,
      isCompleteOwnClose: afterOpenQuote.endsWith('"') || afterOpenQuote.endsWith('".'),
      isDetailKeyConflictsClose: false,
    };
  }

  for (let p = 0; p < PG_INLINE_QUOTED_PATTERNS.length; p++) {
    const pat = PG_INLINE_QUOTED_PATTERNS[p];
    if (!pat || (pat.detailOnly && tag !== 'DETAIL')) {
      continue;
    }
    const m = pat.prefixRe.exec(bodyHead);
    if (m) {
      const afterOpenQuote = body.slice(m[0].length);
      const isComplete = matchesInlinePatternClosingLine(afterOpenQuote, pat);
      if (pat.requireSuffixOrLaterClose && !isComplete) {
        continue;
      }
      return {
        kind: 'inline-pattern',
        inlineIdx: p,
        isCompleteOwnClose: isComplete,
        isDetailKeyConflictsClose: false,
      };
    }
  }

  return {
    kind: 'none',
    inlineIdx: -1,
    isCompleteOwnClose: false,
    isDetailKeyConflictsClose: false,
  };
}

function sanitizeFailClosedToolPrefix(prefix: string): string {
  return prefix.replace(PG_FAIL_CLOSED_COPY_TABLE_PREFIX_RE, '$1[REDACTED]');
}

function sanitizeFailClosedRedactedBody(tag: string, redactedBody: string): string {
  if (tag === 'DETAIL' || tag === 'CONTEXT') {
    return '[REDACTED]';
  }
  let safe = redactedBody
    .replace(PG_FAIL_CLOSED_REDACT_TYPE_RE, '$1[REDACTED]$2')
    .replace(PG_FAIL_CLOSED_REDACT_ENCODING_RE, '$1[REDACTED]$2')
    .replace(PG_FAIL_CLOSED_REDACT_EXPECTED_RE, '$1[REDACTED]$2')
    .replace(PG_FAIL_CLOSED_REDACT_AT_OR_NEAR_RE, 'syntax error $1');
  // Redact any residual quoted identifier other than "[REDACTED]"
  safe = safe.replace(PG_FAIL_CLOSED_QUOTED_IDENT_GLOBAL_RE, (match) =>
    match === '"[REDACTED]"' ? match : '[REDACTED]',
  );
  return safe;
}

function redactDiagnosticBody(
  prefix: string,
  tag: string,
  body: string,
  shouldStripSuffix?: (
    kind: NonNullable<AwaitingBlockClose>['kind'],
    patternIndex?: number,
  ) => boolean,
  hasLaterInlineClose?: (patternIndex: number) => boolean,
): {
  line: string;
  enterRedactedBlock: boolean;
  blockKind: RedactedBlockKind;
  awaitingClose: AwaitingBlockClose;
  closedBlockHint?: ClosedBlockHint;
} {
  const bodyHead = body.slice(0, MAX_BODY_PREFIX_CHARS);

  if (tag === 'DETAIL') {
    // Redact DETAIL: [Partition key of the] Failing row contains (... (single-line or multiline)
    const failingMatch = FAILING_ROW_PREFIX_RE.exec(bodyHead);
    if (failingMatch) {
      const beforeParen = bodyHead.slice(0, failingMatch[0].length - 1);
      const tupleText = body.slice(failingMatch[0].length - 1);
      const tupleState: FailingRowTupleState = {
        parenDepth: 0,
      };
      const closedOnLine = advanceFailingRowTupleState(tupleText, tupleState);
      return {
        line: `${prefix}${beforeParen}([REDACTED]).`,
        enterRedactedBlock: true,
        blockKind: 'fail-closed-detail',
        awaitingClose: closedOnLine
          ? null
          : { kind: 'failing-row', state: tupleState, closeUntilIdx: -1 },
        closedBlockHint: closedOnLine ? { kind: 'failing-row', state: tupleState } : undefined,
      };
    }

    // Redact DETAIL: Key (col1, col2)=(raw_value... (single-line or multiline) linearly via indexOf(')=(')
    if (DETAIL_KEY_START_RE.test(bodyHead)) {
      const eqParenIdx = body.indexOf(')=(');
      if (eqParenIdx !== -1 && eqParenIdx <= MAX_HEADER_SCAN_CHARS) {
        const keyPrefix = body.slice(0, eqParenIdx + 2);
        const rest = body.slice(eqParenIdx + 3);
        const trimmedRest = rest.trimEnd();
        const tail =
          trimmedRest.length > MAX_DETAIL_SUFFIX_TAIL_CHARS
            ? trimmedRest.slice(trimmedRest.length - MAX_DETAIL_SUFFIX_TAIL_CHARS)
            : trimmedRest;
        const safeSuffixMatch = DETAIL_KEY_SAFE_SUFFIX_RE.exec(tail);
        if (safeSuffixMatch) {
          const rawSuffix = safeSuffixMatch[1] ?? '';
          const isSafeSuffix =
            rawSuffix.toLowerCase() === 'already exists.' ||
            PG_SAFE_ECHO_DETAIL_TABLE_SUFFIX_RE.test(rawSuffix);
          const line =
            shouldStripSuffix?.('detail-key') || !isSafeSuffix
              ? `${prefix}${keyPrefix}([REDACTED])`
              : `${prefix}${keyPrefix}([REDACTED]) ${rawSuffix}`;
          return {
            line,
            enterRedactedBlock: true,
            blockKind: 'fail-closed-detail',
            awaitingClose: null,
            closedBlockHint: { kind: 'detail-key' },
          };
        }
        const closedOnLine = isDetailKeyClosingLine(rest);
        if (rest.toLowerCase().includes(') conflicts')) {
          return {
            line: `${prefix}${keyPrefix}([REDACTED]) conflicts with existing key ([REDACTED]).`,
            enterRedactedBlock: true,
            blockKind: 'fail-closed-detail',
            awaitingClose: closedOnLine ? null : { kind: 'detail-key', closeUntilIdx: -1 },
            closedBlockHint: closedOnLine ? { kind: 'detail-key' } : undefined,
          };
        }
        return {
          line: `${prefix}${keyPrefix}([REDACTED])`,
          enterRedactedBlock: true,
          blockKind: 'fail-closed-detail',
          awaitingClose: closedOnLine ? null : { kind: 'detail-key', closeUntilIdx: -1 },
          closedBlockHint: closedOnLine ? { kind: 'detail-key' } : undefined,
        };
      }
    }
  }

  // Fail-closed redaction for CONTEXT: preserve only strictly parsed COPY/JSON headers; redact all other payloads.
  if (tag === 'CONTEXT') {
    const copyParsed = parseContextCopyPrefix(body);
    if (copyParsed) {
      let awaitingClose: AwaitingBlockClose = null;
      let closedBlockHint: ClosedBlockHint | undefined;
      const blockKind: RedactedBlockKind = 'fail-closed-context';
      if (copyParsed.hasPayload) {
        const payload = body.slice(copyParsed.prefix.length);
        const trimmedPayload = payload.trimEnd();
        if (payload.startsWith('"')) {
          const quoteCount = countChar(trimmedPayload, '"');
          const endedWithQuote = trimmedPayload.length >= 2 && trimmedPayload.endsWith('"');
          const closedOnLine = quoteCount >= 2 && quoteCount % 2 === 0 && endedWithQuote;
          if (!closedOnLine) {
            awaitingClose = {
              kind: 'copy-quote',
              quoteCount,
              endedWithQuoteOnOpenLine: endedWithQuote,
              closeUntilIdx: -1,
            };
          } else {
            closedBlockHint = {
              kind: 'copy-quote',
              quoteCount,
              endedWithQuoteOnOpenLine: endedWithQuote,
            };
          }
        }
      }
      return {
        line: copyParsed.hasPayload
          ? `${prefix}${copyParsed.prefix}[REDACTED]`
          : `${prefix}${copyParsed.prefix}`,
        enterRedactedBlock: true,
        blockKind,
        awaitingClose,
        closedBlockHint,
      };
    }

    const jsonCtxMatch = CONTEXT_JSON_DATA_PREFIX_RE.exec(bodyHead);
    if (jsonCtxMatch) {
      return {
        line: `${prefix}${jsonCtxMatch[0]}[REDACTED]`,
        enterRedactedBlock: true,
        blockKind: 'fail-closed-context',
        awaitingClose: null,
      };
    }

    return {
      line: `${prefix}[REDACTED]`,
      enterRedactedBlock: true,
      blockKind: 'fail-closed-context',
      awaitingClose: null,
    };
  }

  // Redact PostgreSQL trailing double-quoted value literals (single-line or multiline, even with embedded quotes).
  // Always enter fail-closed-detail; if the opening quote is unclosed on this line, stay locked until closing quote.
  const openQuoteIdx = matchTrailingQuotedPrefix(bodyHead);
  if (openQuoteIdx !== -1) {
    const literalPrefix = bodyHead.slice(0, openQuoteIdx);
    const afterOpenQuote = body.slice(openQuoteIdx + 1).trimEnd();
    const closedOnLine = afterOpenQuote.endsWith('"') || afterOpenQuote.endsWith('".');
    const trailingDot = afterOpenQuote.endsWith('".') ? '.' : '';
    return {
      line: `${prefix}${literalPrefix}"[REDACTED]"${trailingDot}`,
      enterRedactedBlock: true,
      blockKind: 'fail-closed-detail',
      awaitingClose: closedOnLine ? null : { kind: 'trailing-quote', closeUntilIdx: -1 },
      closedBlockHint: closedOnLine ? { kind: 'trailing-quote' } : undefined,
    };
  }

  // Redact PostgreSQL trailing unquoted value echoes (e.g. improper qualified name).
  for (const prefixRe of PG_TRAILING_UNQUOTED_PREFIX_RES) {
    const m = prefixRe.exec(bodyHead);
    if (m) {
      return {
        line: `${prefix}${m[0]}[REDACTED]`,
        enterRedactedBlock: true,
        blockKind: 'fail-closed-detail',
        awaitingClose: null,
      };
    }
  }

  // Redact PostgreSQL untranslatable character byte sequence errors while preserving encodings.
  const untranslatablePrefix = PG_UNTRANSLATABLE_CHAR_PREFIX_RE.exec(bodyHead);
  if (untranslatablePrefix) {
    const fullMatch =
      body.length <= MAX_BODY_PREFIX_CHARS ? PG_UNTRANSLATABLE_CHAR_FULL_RE.exec(body) : null;
    if (fullMatch) {
      return {
        line: `${prefix}${fullMatch[1]}[REDACTED]${fullMatch[2]}`,
        enterRedactedBlock: true,
        blockKind: 'fail-closed-detail',
        awaitingClose: null,
      };
    }
    return {
      line: `${prefix}${untranslatablePrefix[0]}[REDACTED]`,
      enterRedactedBlock: true,
      blockKind: 'fail-closed-detail',
      awaitingClose: null,
    };
  }

  // Redact PostgreSQL mid-sentence quoted value literals linearly via lastIndexOf().
  // Strictly validate the trailing suffix so multiline values containing embedded needles redact to EOL.
  for (let patternIndex = 0; patternIndex < PG_INLINE_QUOTED_PATTERNS.length; patternIndex++) {
    const pattern = PG_INLINE_QUOTED_PATTERNS[patternIndex];
    if (!pattern || (pattern.detailOnly && tag !== 'DETAIL')) {
      continue;
    }
    const m = pattern.prefixRe.exec(bodyHead);
    if (m) {
      const quoteChar = pattern.quoteChar ?? '"';
      const inlineOpenQuoteIdx = m[0].length - 1;
      const literalPrefix = bodyHead.slice(0, inlineOpenQuoteIdx);
      const afterOpenQuote = body.slice(inlineOpenQuoteIdx + 1);
      let suffixStartIdx = -1;

      if (afterOpenQuote.includes(quoteChar)) {
        const lowerAfter = afterOpenQuote.toLowerCase();
        for (const needle of pattern.suffixNeedles) {
          const idx = lowerAfter.lastIndexOf(needle);
          if (idx > suffixStartIdx) {
            suffixStartIdx = idx;
          }
        }
      }

      if (suffixStartIdx !== -1) {
        const candidateWithQuote = afterOpenQuote.slice(suffixStartIdx).trimEnd();
        if (pattern.validSuffixRe.test(candidateWithQuote)) {
          const suffix = shouldStripSuffix?.('inline-pattern', patternIndex)
            ? ''
            : candidateWithQuote.slice(1);
          return {
            line: `${prefix}${literalPrefix}${quoteChar}[REDACTED]${quoteChar}${suffix}`,
            enterRedactedBlock: true,
            blockKind: 'fail-closed-detail',
            awaitingClose: null,
            closedBlockHint: { kind: 'inline-pattern', pattern, patternIndex },
          };
        }
      }

      if (pattern.requireSuffixOrLaterClose && !hasLaterInlineClose?.(patternIndex)) {
        continue;
      }

      return {
        line: `${prefix}${literalPrefix}${quoteChar}[REDACTED]${quoteChar}`,
        enterRedactedBlock: true,
        blockKind: 'fail-closed-detail',
        awaitingClose: {
          kind: 'inline-pattern',
          pattern,
          patternIndex,
          closeUntilIdx: -1,
        },
      };
    }
  }

  // Fail-closed default for all unrecognized DETAIL: lines (XML parse payloads, bound parameters, etc.)
  if (tag === 'DETAIL') {
    return {
      line: `${prefix}[REDACTED]`,
      enterRedactedBlock: true,
      blockKind: 'fail-closed-detail',
      awaitingClose: null,
    };
  }

  return {
    line: `${prefix}${body}`,
    enterRedactedBlock: false,
    blockKind: 'none',
    awaitingClose: null,
  };
}

/**
 * Sanitizes PostgreSQL / Docker stderr to prevent secrets and raw production
 * row data (DETAIL tuples/XML/parameters, CONTEXT COPY/JSON/parameters,
 * LINE/STATEMENT/Command literals, and PostgreSQL error value literals)
 * from leaking into compliance reports.
 */
export function sanitizeStderr(
  raw: string,
  secrets: string[],
  options?: { truncated?: boolean },
): string {
  const isTruncated = options?.truncated === true;
  // Pass 1: redact explicit secrets and URI credentials before stripping ANSI/control/BiDi sequences.
  let clean = redactSecretsAndUrlCredentials(raw, secrets);
  const stripped = stripUnsafeControlAndBidi(clean, { preserveNewlines: true });
  // Pass 2: redact again after stripping escape/control/BiDi sequences so secrets split by escapes cannot bypass redaction.
  clean = stripped !== clean ? redactSecretsAndUrlCredentials(stripped, secrets) : stripped;

  const lines = clean.split('\n');
  const sanitizedLines: string[] = [];

  // Single O(N) backward pass to precompute the LAST closing-line index for all 5
  // close-delimited multiline block kinds (failing-row, detail-key, copy-quote,
  // trailing-quote, inline-pattern).
  // Crucially, opener lines NEVER skip recording outer closer indices for OTHER block types
  // or for mismatched/unclosed suffixes: a closer slot is skipped ONLY for `opener.kind`
  // itself when line `i` is a valid complete closing line for its own `opener.kind`.
  const patternCount = PG_INLINE_QUOTED_PATTERNS.length;
  const lastFailingRowClose = new Int32Array(lines.length).fill(-1);
  const lastDetailKeyClose = new Int32Array(lines.length).fill(-1);
  const lastCopyQuoteClose = new Int32Array(lines.length).fill(-1);
  const lastTrailingQuoteClose = new Int32Array(lines.length).fill(-1);
  const lastInlineClose = new Int32Array(lines.length * patternCount).fill(-1);

  let seenFailingRowClose = -1;
  let seenDetailKeyClose = -1;
  let seenCopyQuoteClose = -1;
  let seenTrailingQuoteClose = -1;
  const seenInlineClose = new Int32Array(patternCount).fill(-1);

  const recordOuterClosers = (
    lineIdx: number,
    line: string,
    trimmedEnd: string,
    opener: OpenerClassification | null,
    isPrimaryErrorToolLine: boolean,
  ): void => {
    // Only skip a closer slot for the opener's OWN kind on genuine tool-prefixed complete
    // diagnostic lines. Bare column-0 ERROR:/DETAIL:/CONTEXT: lines NEVER skip recording
    // closer indices so embedded same-kind or cross-kind openers inside multiline row values
    // can never clear or mask an outer closing delimiter.
    const skipFailingRow =
      opener !== null && opener.isCompleteOwnClose && opener.kind === 'failing-row';
    const skipDetailKey =
      opener !== null && opener.isCompleteOwnClose && opener.kind === 'detail-key';
    const skipCopyQuote =
      opener !== null && opener.isCompleteOwnClose && opener.kind === 'copy-quote';
    const skipTrailingQuote =
      opener !== null && opener.isCompleteOwnClose && opener.kind === 'trailing-quote';
    const ownInlinePattern =
      opener !== null && opener.isCompleteOwnClose && opener.kind === 'inline-pattern'
        ? PG_INLINE_QUOTED_PATTERNS[opener.inlineIdx]
        : undefined;

    if (!skipFailingRow && seenFailingRowClose === -1 && trimmedEnd.endsWith(').')) {
      seenFailingRowClose = lineIdx;
    }
    if (!skipDetailKey && seenDetailKeyClose === -1 && isDetailKeyClosingLine(line)) {
      seenDetailKeyClose = lineIdx;
    }

    const doubleQuoteCount = countChar(trimmedEnd, '"');
    const hasOuterQuoteClose =
      (trimmedEnd.endsWith('"') || trimmedEnd.endsWith('".')) &&
      (!isPrimaryErrorToolLine || doubleQuoteCount % 2 === 1);
    if (hasOuterQuoteClose) {
      if (!skipCopyQuote && seenCopyQuoteClose === -1 && trimmedEnd.endsWith('"')) {
        seenCopyQuoteClose = lineIdx;
      }
      if (!skipTrailingQuote && seenTrailingQuoteClose === -1) {
        seenTrailingQuoteClose = lineIdx;
      }
    }

    const hasAnyInlineQuote = doubleQuoteCount > 0 || line.includes("'");
    if (hasAnyInlineQuote) {
      let lowerLine: string | undefined;
      for (let p = 0; p < patternCount; p++) {
        if (seenInlineClose[p] !== -1) {
          continue;
        }
        const pat = PG_INLINE_QUOTED_PATTERNS[p];
        if (!pat) {
          continue;
        }
        if (
          ownInlinePattern &&
          opener !== null &&
          (p === opener.inlineIdx || pat.validSuffixRe === ownInlinePattern.validSuffixRe)
        ) {
          continue;
        }
        const quoteChar = pat.quoteChar ?? '"';
        if (quoteChar === '"' ? doubleQuoteCount === 0 : !line.includes(quoteChar)) {
          continue;
        }
        if (lowerLine === undefined) {
          lowerLine = line.toLowerCase();
        }
        if (matchesInlinePatternClosingLine(line, pat, lowerLine)) {
          seenInlineClose[p] = lineIdx;
        }
      }
    }
  };

  for (let i = lines.length - 1; i >= 0; i--) {
    lastFailingRowClose[i] = seenFailingRowClose;
    lastDetailKeyClose[i] = seenDetailKeyClose;
    lastCopyQuoteClose[i] = seenCopyQuoteClose;
    lastTrailingQuoteClose[i] = seenTrailingQuoteClose;
    const inlineOffset = i * patternCount;
    for (let p = 0; p < patternCount; p++) {
      lastInlineClose[inlineOffset + p] = seenInlineClose[p] ?? -1;
    }

    const line = lines[i] ?? '';
    const head = line.slice(0, MAX_HEADER_SCAN_CHARS);

    if (matchStrictPsqlPrefixEnd(line) !== -1 || PG_STRICT_PG_RESTORE_RE.test(head)) {
      const trimmedEnd = line.trimEnd();
      const parsedToolLine = parsePgDiagnosticLine(line, 'none');
      const opener: OpenerClassification =
        parsedToolLine.kind === 'diagnostic'
          ? classifyDiagnosticOpener(parsedToolLine.tag, parsedToolLine.body)
          : { kind: 'none', inlineIdx: -1, isCompleteOwnClose: false, isDetailKeyConflictsClose: false };
      const isPrimaryErrorToolLine =
        parsedToolLine.kind === 'diagnostic' &&
        (parsedToolLine.tag === 'ERROR' ||
          parsedToolLine.tag === 'FATAL' ||
          parsedToolLine.tag === 'PANIC');

      recordOuterClosers(i, line, trimmedEnd, opener, isPrimaryErrorToolLine);
      continue;
    }

    if (PG_STMT_TAG_RE.test(head)) {
      // Do NOT clear outer `seen*Close` indices: an embedded `LINE 1:` / `STATEMENT:` /
      // `QUERY:` / `Command was:` line inside a multiline value must never erase a later
      // closing delimiter.
      const trimmedEnd = line.trimEnd();
      if (seenFailingRowClose === -1 && trimmedEnd.endsWith(').')) {
        seenFailingRowClose = i;
      }
      if (seenDetailKeyClose === -1 && isDetailKeyClosingLine(line)) {
        seenDetailKeyClose = i;
      }
      const stmtDoubleQuoteCount = countChar(trimmedEnd, '"');
      if (
        stmtDoubleQuoteCount % 2 === 1 &&
        (trimmedEnd.endsWith('"') || trimmedEnd.endsWith('".'))
      ) {
        if (seenCopyQuoteClose === -1 && trimmedEnd.endsWith('"')) {
          seenCopyQuoteClose = i;
        }
        if (seenTrailingQuoteClose === -1) {
          seenTrailingQuoteClose = i;
        }
      }
      if (stmtDoubleQuoteCount > 0 || line.includes("'")) {
        let lowerLine: string | undefined;
        for (let p = 0; p < patternCount; p++) {
          if (seenInlineClose[p] !== -1) {
            continue;
          }
          const pat = PG_INLINE_QUOTED_PATTERNS[p];
          if (!pat) {
            continue;
          }
          const quoteChar = pat.quoteChar ?? '"';
          if (quoteChar === '"' ? stmtDoubleQuoteCount === 0 : !line.includes(quoteChar)) {
            continue;
          }
          if (lowerLine === undefined) {
            lowerLine = line.toLowerCase();
          }
          if (matchesInlinePatternClosingLine(line, pat, lowerLine)) {
            seenInlineClose[p] = i;
          }
        }
      }
      continue;
    }

    const trimmedEnd = line.trimEnd();
    recordOuterClosers(i, line, trimmedEnd, null, false);
  }

  const getLaterCloseIdx = (
    kind: NonNullable<AwaitingBlockClose>['kind'],
    lineIdx: number,
    patternIndex = -1,
  ): number => {
    if (kind === 'failing-row') {
      return lastFailingRowClose[lineIdx] ?? -1;
    }
    if (kind === 'detail-key') {
      return lastDetailKeyClose[lineIdx] ?? -1;
    }
    if (kind === 'copy-quote') {
      return lastCopyQuoteClose[lineIdx] ?? -1;
    }
    if (kind === 'trailing-quote') {
      return lastTrailingQuoteClose[lineIdx] ?? -1;
    }
    if (kind === 'inline-pattern' && patternIndex >= 0) {
      return lastInlineClose[lineIdx * patternCount + patternIndex] ?? -1;
    }
    return -1;
  };

  const resolveAwaitingClose = (
    candidate: AwaitingBlockClose,
    closedHint: ClosedBlockHint | undefined,
    lineIdx: number,
  ): AwaitingBlockClose => {
    if (candidate) {
      const laterIdx = getLaterCloseIdx(
        candidate.kind,
        lineIdx,
        candidate.kind === 'inline-pattern' ? candidate.patternIndex : -1,
      );
      if (
        candidate.kind === 'copy-quote' &&
        candidate.endedWithQuoteOnOpenLine &&
        laterIdx === -1
      ) {
        return null;
      }
      return { ...candidate, closeUntilIdx: laterIdx };
    }

    if (closedHint) {
      const laterIdx = getLaterCloseIdx(
        closedHint.kind,
        lineIdx,
        closedHint.kind === 'inline-pattern' ? closedHint.patternIndex : -1,
      );
      if (laterIdx > lineIdx) {
        if (closedHint.kind === 'failing-row') {
          return { kind: 'failing-row', state: closedHint.state, closeUntilIdx: laterIdx };
        }
        if (closedHint.kind === 'detail-key') {
          return { kind: 'detail-key', closeUntilIdx: laterIdx };
        }
        if (closedHint.kind === 'copy-quote') {
          return {
            kind: 'copy-quote',
            quoteCount: closedHint.quoteCount,
            endedWithQuoteOnOpenLine: closedHint.endedWithQuoteOnOpenLine,
            closeUntilIdx: laterIdx,
          };
        }
        if (closedHint.kind === 'trailing-quote') {
          return { kind: 'trailing-quote', closeUntilIdx: laterIdx };
        }
        return {
          kind: 'inline-pattern',
          pattern: closedHint.pattern,
          patternIndex: closedHint.patternIndex,
          closeUntilIdx: laterIdx,
        };
      }
    }

    return null;
  };

  let redactedBlockKind: RedactedBlockKind = 'none';
  let awaitingClose: AwaitingBlockClose = null;
  let inCommandBlock = false;
  let commandReturnBlockKind: RedactedBlockKind = 'none';
  let commandSqlState = createDualSqlLiteralState();
  let stmtSqlState: DualSqlLiteralState | null = null;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const originalLine = lines[lineIdx] ?? '';

    // Once inside a pg_restore `Command was:` multiline SQL block, never exit while inside an
    // unclosed SQL string literal, quoted identifier, dollar-quote, or block comment in BOTH
    // standard and legacy modes. When only one mode is open (single-sided ambiguity), stay
    // fail-closed and exit ONLY on a strong trusted tool boundary into `fail-closed-context`
    // so forged headers inside a multiline value can never leak arbitrary error text or
    // subsequent `WARNING:`/`HINT:` lines.
    if (inCommandBlock) {
      const stdInside = isInsideSqlLiteralOrComment(commandSqlState.std);
      const legacyInside = isInsideSqlLiteralOrComment(commandSqlState.legacy);
      if (stdInside && legacyInside) {
        advanceDualSqlState(originalLine, commandSqlState);
        continue;
      }
      const head = originalLine.slice(0, MAX_HEADER_SCAN_CHARS);
      const singleSidedAmbiguous = stdInside !== legacyInside;
      const canExitCommand =
        singleSidedAmbiguous || commandReturnBlockKind !== 'none'
          ? isStrongTrustedToolBoundary(head)
          : PG_STRICT_PG_RESTORE_RE.test(head);
      if (!canExitCommand) {
        advanceDualSqlState(originalLine, commandSqlState);
        continue;
      }
      inCommandBlock = false;
      redactedBlockKind = singleSidedAmbiguous ? 'fail-closed-context' : commandReturnBlockKind;
      commandReturnBlockKind = 'none';
      awaitingClose = null;
      commandSqlState = createDualSqlLiteralState();
    }

    // While inside an unclosed SQL literal/identifier/comment in STATEMENT:/LINE N:/QUERY:,
    // never exit when both modes are open; when only one mode is open (single-sided ambiguity),
    // stay fail-closed and exit ONLY on a strong trusted tool boundary into `fail-closed-context`.
    if (stmtSqlState !== null) {
      const stdInside = isInsideSqlLiteralOrComment(stmtSqlState.std);
      const legacyInside = isInsideSqlLiteralOrComment(stmtSqlState.legacy);
      if (stdInside && legacyInside) {
        advanceDualSqlState(originalLine, stmtSqlState);
        continue;
      }
      if (stdInside !== legacyInside) {
        const head = originalLine.slice(0, MAX_HEADER_SCAN_CHARS);
        if (!isStrongTrustedToolBoundary(head)) {
          advanceDualSqlState(originalLine, stmtSqlState);
          continue;
        }
        redactedBlockKind = 'fail-closed-context';
        awaitingClose = null;
        stmtSqlState = null;
      }
    }

    // While inside an unclosed multiline DETAIL/CONTEXT tuple, COPY value, or quoted ERROR literal,
    // no severity or tool header embedded inside data may exit the redacted block.
    if (awaitingClose !== null) {
      if (awaitingClose.closeUntilIdx >= 0) {
        if (lineIdx >= awaitingClose.closeUntilIdx) {
          awaitingClose = null;
        }
        continue;
      }
      const trimmedEnd = originalLine.trimEnd();
      if (awaitingClose.kind === 'failing-row') {
        if (advanceFailingRowTupleState(originalLine, awaitingClose.state)) {
          awaitingClose = null;
        }
      } else if (awaitingClose.kind === 'detail-key') {
        if (isDetailKeyClosingLine(originalLine)) {
          awaitingClose = null;
        }
      } else if (awaitingClose.kind === 'copy-quote') {
        awaitingClose.quoteCount += countChar(trimmedEnd, '"');
        if (awaitingClose.quoteCount % 2 === 0 && trimmedEnd.endsWith('"')) {
          awaitingClose = null;
        }
      } else if (awaitingClose.kind === 'trailing-quote') {
        if (trimmedEnd.endsWith('"') || trimmedEnd.endsWith('".')) {
          awaitingClose = null;
        }
      } else if (awaitingClose.kind === 'inline-pattern') {
        if (matchesInlinePatternClosingLine(originalLine, awaitingClose.pattern)) {
          awaitingClose = null;
        }
      }
      continue;
    }

    const parsed = parsePgDiagnosticLine(originalLine, redactedBlockKind);
    const prevFailClosed: boolean =
      redactedBlockKind === 'fail-closed-detail' || redactedBlockKind === 'fail-closed-context';
    const lineHead = originalLine.slice(0, MAX_HEADER_SCAN_CHARS);
    const isHardToolBoundary =
      matchStrictPsqlPrefixEnd(originalLine) !== -1 || PG_STRICT_PG_RESTORE_RE.test(lineHead);

    if (parsed.kind === 'stmt') {
      sanitizedLines.push(`${parsed.header} [REDACTED]`);
      const nextStmtBlockKind: RedactedBlockKind = prevFailClosed
        ? redactedBlockKind
        : isTruncated
          ? 'fail-closed-detail'
          : 'normal';
      redactedBlockKind = nextStmtBlockKind;
      awaitingClose = null;
      if (parsed.isCommandWas) {
        inCommandBlock = true;
        commandReturnBlockKind = prevFailClosed
          ? redactedBlockKind
          : isTruncated
            ? 'fail-closed-detail'
            : 'none';
        stmtSqlState = null;
        commandSqlState = createDualSqlLiteralState();
        advanceDualSqlState(parsed.remainder, commandSqlState);
      } else {
        stmtSqlState = createDualSqlLiteralState();
        advanceDualSqlState(parsed.remainder, stmtSqlState);
      }
      continue;
    }

    if (parsed.kind === 'diagnostic') {
      const stripSuffix = (
        kind: NonNullable<AwaitingBlockClose>['kind'],
        patternIndex = -1,
      ): boolean =>
        prevFailClosed || isTruncated || getLaterCloseIdx(kind, lineIdx, patternIndex) > lineIdx;
      const hasLaterInlineClose = (patternIndex: number): boolean =>
        getLaterCloseIdx('inline-pattern', lineIdx, patternIndex) > lineIdx;
      const redacted = redactDiagnosticBody(
        parsed.prefix,
        parsed.tag,
        parsed.body,
        stripSuffix,
        hasLaterInlineClose,
      );
      if (prevFailClosed) {
        if (isHardToolBoundary) {
          // Inside fail-closed DETAIL/CONTEXT, never downgrade back to 'normal' and never echo
          // attacker-controlled filenames, table names, type names, or constraint identifiers.
          if (PG_SAFE_FAIL_CLOSED_PG_RESTORE_RE.test(lineHead)) {
            redactedBlockKind = 'fail-closed-context';
            awaitingClose = null;
            stmtSqlState = null;
            sanitizedLines.push(redacted.line);
            continue;
          }
          const isAllowedFailClosedTool =
            PG_STRICT_PSQL_ERROR_RE.test(lineHead) ||
            PG_STRICT_PG_RESTORE_QUERY_ERROR_RE.test(lineHead);
          if (!isAllowedFailClosedTool) {
            continue;
          }
          const safePrefix = sanitizeFailClosedToolPrefix(parsed.prefix);
          if (redacted.enterRedactedBlock) {
            const redactedBodyPart = redacted.line.slice(parsed.prefix.length);
            const safeBody = sanitizeFailClosedRedactedBody(parsed.tag, redactedBodyPart);
            redactedBlockKind = 'fail-closed-context';
            awaitingClose = resolveAwaitingClose(
              redacted.awaitingClose,
              redacted.closedBlockHint,
              lineIdx,
            );
            stmtSqlState = null;
            sanitizedLines.push(`${safePrefix}${safeBody}`);
            continue;
          }
          const trimmedBody = parsed.body.trimEnd();
          if (
            trimmedBody.length <= MAX_HEADER_SCAN_CHARS &&
            PG_SAFE_FAIL_CLOSED_ERROR_BODY_RE.test(trimmedBody)
          ) {
            const safeBody = trimmedBody.replace(
              PG_FAIL_CLOSED_QUOTED_IDENT_GLOBAL_RE,
              '[REDACTED]',
            );
            redactedBlockKind = 'fail-closed-context';
            awaitingClose = null;
            stmtSqlState = null;
            sanitizedLines.push(`${safePrefix}${safeBody}`);
            continue;
          }
          // Unrecognized or spoofed tool-prefixed line inside fail-closed DETAIL/CONTEXT: drop.
          continue;
        }
        // Inside fail-closed DETAIL/CONTEXT without a hard tool boundary, uniformly redact the
        // body to `[REDACTED]` and never echo column/table/type/pattern prefixes verbatim.
        redactedBlockKind =
          redacted.blockKind === 'fail-closed-context' || parsed.tag === 'CONTEXT'
            ? 'fail-closed-context'
            : 'fail-closed-detail';
        awaitingClose = resolveAwaitingClose(
          redacted.awaitingClose,
          redacted.closedBlockHint,
          lineIdx,
        );
        stmtSqlState = null;
        sanitizedLines.push(`${parsed.prefix}[REDACTED]`);
        continue;
      }

      const resolvedAwaiting = resolveAwaitingClose(
        redacted.awaitingClose,
        redacted.closedBlockHint,
        lineIdx,
      );
      if (isTruncated && redacted.enterRedactedBlock && resolvedAwaiting === null) {
        // Under maxCapture truncation, a block that looks single-line may be a multiline value
        // whose real closing delimiter was cut off after the capture limit: stay fail-closed.
        redactedBlockKind =
          redacted.blockKind === 'fail-closed-context'
            ? 'fail-closed-context'
            : 'fail-closed-detail';
      } else {
        redactedBlockKind = redacted.enterRedactedBlock ? redacted.blockKind : 'none';
      }
      awaitingClose = resolvedAwaiting;
      stmtSqlState = null;
      sanitizedLines.push(redacted.line);
      continue;
    }

    // Drop continuation lines belonging to a redacted DETAIL / CONTEXT / STATEMENT / LINE / Command / literal block
    if (redactedBlockKind !== 'none') {
      if (stmtSqlState !== null) {
        advanceDualSqlState(originalLine, stmtSqlState);
      }
      continue;
    }

    // Redact standalone indented or inline diagnostic/statement fragments if prefixed unexpectedly
    const inlineSplit = findInlineStmtOrTagSplit(originalLine);
    if (inlineSplit) {
      if (inlineSplit.kind === 'stmt') {
        sanitizedLines.push(`${inlineSplit.header} [REDACTED]`);
        redactedBlockKind = isTruncated ? 'fail-closed-detail' : 'normal';
        awaitingClose = null;
        if (inlineSplit.isCommandWas) {
          inCommandBlock = true;
          commandReturnBlockKind = isTruncated ? 'fail-closed-detail' : 'none';
          stmtSqlState = null;
          commandSqlState = createDualSqlLiteralState();
          advanceDualSqlState(inlineSplit.remainder, commandSqlState);
        } else {
          stmtSqlState = createDualSqlLiteralState();
          advanceDualSqlState(inlineSplit.remainder, stmtSqlState);
        }
        continue;
      }
      if (inlineSplit.kind === 'diagnostic') {
        const hasLaterInlineClose = (patternIndex: number): boolean =>
          getLaterCloseIdx('inline-pattern', lineIdx, patternIndex) > lineIdx;
        const redacted = redactDiagnosticBody(
          inlineSplit.prefix,
          inlineSplit.tag,
          inlineSplit.body,
          (kind, patternIndex = -1) =>
            isTruncated || getLaterCloseIdx(kind, lineIdx, patternIndex) > lineIdx,
          hasLaterInlineClose,
        );
        const resolvedAwaiting = resolveAwaitingClose(
          redacted.awaitingClose,
          redacted.closedBlockHint,
          lineIdx,
        );
        if (isTruncated && redacted.enterRedactedBlock && resolvedAwaiting === null) {
          redactedBlockKind =
            redacted.blockKind === 'fail-closed-context'
              ? 'fail-closed-context'
              : 'fail-closed-detail';
        } else {
          redactedBlockKind = redacted.enterRedactedBlock ? redacted.blockKind : 'none';
        }
        awaitingClose = resolvedAwaiting;
        stmtSqlState = null;
        sanitizedLines.push(redacted.line);
        continue;
      }
    }

    sanitizedLines.push(originalLine);
  }

  const joined = sanitizedLines.join('\n').trim();
  if (joined.length > MAX_STDERR_CHARS) {
    let start = joined.length - MAX_STDERR_CHARS;
    const firstCode = joined.charCodeAt(start);
    if (firstCode >= 0xdc00 && firstCode <= 0xdfff) {
      start++;
    }
    return `...${joined.slice(start)}`;
  }
  return joined;
}

interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  stderrTruncated?: boolean;
}

/**
 * Environment variables stripped from spawned Docker CLI subprocesses as defense-in-depth
 * against glibc CVE-2026-136270 (`OUTPUT_CHARSET=UTF-7` + `LANGUAGE` setuid escalation).
 * BackupCert also never passes `-e OUTPUT_CHARSET` or `-e LANGUAGE` into containers.
 */
export const STRIPPED_DOCKER_ENV_VARS = new Set(['OUTPUT_CHARSET', 'LANGUAGE']);

export function buildSanitizedDockerEnv(
  extraEnv?: NodeJS.ProcessEnv,
  baseEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const envMap = new Map<string, string | undefined>();
  for (const [key, value] of Object.entries(baseEnv)) {
    if (!STRIPPED_DOCKER_ENV_VARS.has(key)) {
      envMap.set(key, value);
    }
  }
  if (extraEnv) {
    for (const [key, value] of Object.entries(extraEnv)) {
      if (!STRIPPED_DOCKER_ENV_VARS.has(key)) {
        envMap.set(key, value);
      }
    }
  }
  return Object.fromEntries(envMap) as NodeJS.ProcessEnv;
}

async function runProcess(
  command: string,
  args: string[],
  options: {
    timeoutMs: number;
    stdinText?: string;
    maxOutputBytes?: number;
    env?: NodeJS.ProcessEnv;
  },
): Promise<ExecResult> {
  if (options.timeoutMs <= 0) {
    throw new TimeoutError(`Command "${command} ${args[0] ?? ''}" exceeded remaining timeout budget`);
  }

  const maxOutputBytes = options.maxOutputBytes ?? 10 * 1024 * 1024;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: buildSanitizedDockerEnv(options.env),
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stderrTruncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, clampTimeoutMs(options.timeoutMs));

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdoutBytes < maxOutputBytes) {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes < maxOutputBytes) {
        const remaining = maxOutputBytes - stderrBytes;
        if (chunk.length <= remaining) {
          stderrChunks.push(chunk);
          stderrBytes += chunk.length;
        } else {
          stderrChunks.push(chunk.subarray(0, remaining));
          stderrBytes += remaining;
          stderrTruncated = true;
        }
      } else {
        stderrTruncated = true;
      }
    });

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code !== 'EPIPE') {
        reject(err);
      }
    });

    if (options.stdinText !== undefined) {
      child.stdin.end(options.stdinText, 'utf8');
    } else {
      child.stdin.end();
    }

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) {
        reject(new TimeoutError(`Command "${command} ${args[0] ?? ''}" timed out after ${options.timeoutMs}ms`));
        return;
      }
      resolve({
        exitCode: code ?? 1,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        stderrTruncated,
      });
    });
  });
}

async function finishHashFromHandle(
  fh: fsp.FileHandle,
  hash: crypto.Hash,
  startOffset: number,
): Promise<{ sha256: string; sizeBytes: number }> {
  const buf = Buffer.allocUnsafe(64 * 1024);
  let offset = startOffset;
  while (true) {
    const { bytesRead } = await fh.read(buf, 0, buf.length, offset);
    if (bytesRead === 0) {
      break;
    }
    hash.update(buf.subarray(0, bytesRead));
    offset += bytesRead;
  }
  return {
    sha256: hash.digest('hex'),
    sizeBytes: offset,
  };
}

function createNonClosingHandleReadStream(
  fh: fsp.FileHandle,
  chunkSize = 64 * 1024,
): { stream: Readable; waitIdle: () => Promise<void> } {
  let offset = 0;
  let reading = false;
  let destroyed = false;
  let pendingRead: Promise<void> = Promise.resolve();

  const stream = new Readable({
    highWaterMark: chunkSize,
    read(size) {
      if (reading || destroyed) {
        return;
      }
      reading = true;
      const toRead = Math.max(1024, Math.min(size || chunkSize, chunkSize));
      const buf = Buffer.allocUnsafe(toRead);
      pendingRead = fh
        .read(buf, 0, toRead, offset)
        .then(({ bytesRead }) => {
          reading = false;
          if (destroyed) {
            return;
          }
          if (bytesRead === 0) {
            this.push(null);
            return;
          }
          offset += bytesRead;
          this.push(buf.subarray(0, bytesRead));
        })
        .catch((err: unknown) => {
          reading = false;
          if (!destroyed) {
            this.destroy(err instanceof Error ? err : new Error(String(err)));
          }
        });
    },
    destroy(err, callback) {
      destroyed = true;
      callback(err);
    },
  });

  return {
    stream,
    waitIdle: () => pendingRead,
  };
}

const MAX_PLAIN_SQL_META_LINE_CHARS = 256;
const MAX_DOLLAR_TAG_CHARS = 128;
const PG_DUMP_RESTRICT_LINE_RE = /^\\restrict[ \t]+([A-Za-z0-9]{1,128})[ \t]*$/;
const PG_DUMP_UNRESTRICT_LINE_RE = /^\\unrestrict[ \t]+([A-Za-z0-9]{1,128})[ \t]*$/;

function isPgHorizSpaceChar(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v';
}

function isSqlIdentStartChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f ||
    code >= 0x80
  );
}

function isSqlIdentPartChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f ||
    code === 0x24 ||
    code >= 0x80
  );
}

function isDollarTagPartChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f ||
    code >= 0x80
  );
}

function extractSafeMetaCommandToken(cmdLine: string): string {
  let end = 1;
  while (end < cmdLine.length && end < 32) {
    const code = cmdLine.charCodeAt(end);
    if (code <= 0x20 || code >= 0x7f) {
      break;
    }
    if (end === 1 && (cmdLine[end] === '!' || cmdLine[end] === '?' || cmdLine[end] === '.')) {
      end = 2;
      break;
    }
    if (end > 1 && !/[A-Za-z0-9_-]/.test(cmdLine[end]!)) {
      break;
    }
    end++;
  }
  const raw = cmdLine.slice(0, end);
  return /^\\[\x21-\x7e]{0,31}$/.test(raw) ? raw : '\\<unknown>';
}

/**
 * Streaming linear-time O(N) SQL/psql lexical guard for plain SQL and `.sql.gz` restores.
 *
 * - Accurately tracks single-quoted strings (`'...'` and `E'...'`, plus legacy
 *   `standard_conforming_strings = off`), double-quoted identifiers, `$tag$...$tag$`
 *   dollar-quoted strings, `--` line comments, nested `/* ... *\/` block comments,
 *   and `COPY ... FROM stdin; ... \.` data blocks across arbitrary chunk boundaries.
 * - Rejects disallowed unquoted top-level `psql` backslash meta-commands (`\!`, `\q`,
 *   `\unset`, `\set`, `\o`, `\i`, `\gexec`, `\watch`, `\echo`, etc.) before they reach `psql`.
 * - When `supersedePgDumpRestrict` is true (container `psql` supports native `\restrict`),
 *   safely supersedes legitimate paired PG 16.10+/17.6+/18+/19+ `pg_dump` `\restrict <key>` /
 *   `\unrestrict <key>` lines with SQL comments so BackupCert's stronger outer `\restrict`
 *   covers the entire untrusted stream, and fails closed on nested/mismatched/unclosed keys.
 * - Rejects unterminated `COPY ... FROM stdin;` blocks at EOF.
 */
export function createPlainSqlRestoreGuard(options: {
  supersedePgDumpRestrict: boolean;
  eofPrefix?: Buffer;
  eofTrailer?: Buffer | ((hasPendingSqlStatement: boolean) => Buffer);
  onComplete?: () => void;
}): Transform {
  type LexState =
    | 'normal'
    | 'single_quote'
    | 'double_quote'
    | 'dollar_quote'
    | 'line_comment'
    | 'block_comment'
    | 'copy_wait_eol'
    | 'copy_data'
    | 'backslash_line';

  const decoder = new StringDecoder('utf8');
  let state: LexState = 'normal';
  let sawAnyData = false;
  let checkedBom = false;
  let prefixEmitted = false;

  // Normal-state tiny lookahead / lexical trackers
  let atLineStart = true;
  let inUnquotedIdent = false;
  let inNumericLiteral = false;
  let pendingDash = false;
  let pendingSlash = false;
  let pendingEscapeE = false;
  let pendingDollar: string | null = null;

  // Quote / comment trackers
  let standardConformingStrings = true;
  let explicitEscapeString = false;
  let crossNewlineEscapeContinuation = false;
  let singleQuoteEscape = false;
  let singleQuoteTrailingBackslashes = 0;
  let pendingQuoteBackslash = false;
  let pendingSingleQuoteClose = false;
  // Distinguishes same-\n-line literal `\r` continuations (where psql's `<xqs>` stays in `<xe>`)
  // from cross-`\n` continuations (where psql's `gets_fromFile()` splits lines so psql parses
  // the continuation as `<xq>` while the PostgreSQL server parses it as `<xe>`).
  let quoteContinueState: 'none' | 'need_newline' | 'ready_same_line' | 'ready_cross_line' = 'none';
  let quoteContinueIsEscape = false;
  let quoteContinueFromCrossLineEscape = false;
  let quoteContinueScsBuf: string | null = null;
  let quoteContinueSetConfigBuf: string | null = null;
  let pendingDoubleQuoteClose = false;
  let doubleQuoteIdentBuf = '';
  let capturingDoubleQuoteIdent = false;
  let dollarTag = '';
  let dollarMatchPos = 0;
  let dollarArgBuf = '';
  let capturingDollarArg = false;
  let blockCommentDepth = 0;
  let pendingCommentSlash = false;
  let pendingCommentStar = false;

  // Statement trackers (COPY ... FROM stdin; and standard_conforming_strings toggles)
  let hasPendingSqlStatement = false;
  let parenDepth = 0;
  let currentWord = '';
  let stmtFirstWord = '';
  let copySourceDecided = false;
  let copyExpectingSource = false;
  let copyIsFromStdin = false;
  let copyWaitComment = false;
  let sawScsIdent = false;
  let pendingScsValue: boolean | null = null;
  let setConfigStage: 0 | 1 | 2 | 3 = 0;
  let setConfigArgBuf = '';
  let setConfigCapturingQuote = false;
  let scsCapturingQuote = false;
  let scsQuoteBuf = '';

  // COPY data line state: 0=line start, 1=saw '\', 2=saw '\.', 3=saw '\.\r', -1=other
  let copyLineState: -1 | 0 | 1 | 2 | 3 = 0;

  // Backslash command buffering
  let backslashAtLineStart = false;
  let backslashBuf = '';
  let activeDumpRestrictKey: string | null = null;

  const resetStatementTracking = () => {
    hasPendingSqlStatement = false;
    currentWord = '';
    stmtFirstWord = '';
    copySourceDecided = false;
    copyExpectingSource = false;
    copyIsFromStdin = false;
    copyWaitComment = false;
    parenDepth = 0;
    sawScsIdent = false;
    pendingScsValue = null;
    setConfigStage = 0;
    setConfigArgBuf = '';
    setConfigCapturingQuote = false;
    scsCapturingQuote = false;
    scsQuoteBuf = '';
    quoteContinueState = 'none';
    quoteContinueIsEscape = false;
    quoteContinueFromCrossLineEscape = false;
    crossNewlineEscapeContinuation = false;
    quoteContinueScsBuf = null;
    quoteContinueSetConfigBuf = null;
    doubleQuoteIdentBuf = '';
    capturingDoubleQuoteIdent = false;
    dollarArgBuf = '';
    capturingDollarArg = false;
  };

  const clearQuoteContinue = () => {
    if (quoteContinueScsBuf !== null) {
      const parsed = parseBooleanSqlSetting(quoteContinueScsBuf);
      if (parsed !== null) {
        pendingScsValue = parsed;
      }
      quoteContinueScsBuf = null;
    }
    if (quoteContinueSetConfigBuf !== null) {
      applyCapturedSetConfigArg(quoteContinueSetConfigBuf);
      quoteContinueSetConfigBuf = null;
    }
    quoteContinueState = 'none';
    quoteContinueIsEscape = false;
    quoteContinueFromCrossLineEscape = false;
  };

  const resolveNonStdinCopySource = () => {
    if (stmtFirstWord === 'copy' && parenDepth === 0 && copyExpectingSource) {
      copyExpectingSource = false;
      copySourceDecided = true;
      copyIsFromStdin = false;
    }
  };

  const parseBooleanSqlSetting = (val: string): boolean | null => {
    const lower = val.trim().toLowerCase();
    if (lower === 'off' || lower === 'false' || lower === '0' || lower === 'no') {
      return false;
    }
    if (lower === 'on' || lower === 'true' || lower === '1' || lower === 'yes') {
      return true;
    }
    return null;
  };

  const applyCapturedSetConfigArg = (argText: string) => {
    if (setConfigStage === 2) {
      setConfigStage =
        argText.trim().toLowerCase() === 'standard_conforming_strings' ? 3 : 0;
    } else if (setConfigStage === 3) {
      const parsed = parseBooleanSqlSetting(argText);
      if (parsed !== null) {
        pendingScsValue = parsed;
      }
      setConfigStage = 0;
    }
  };

  const finishWord = () => {
    if (currentWord.length === 0) {
      return;
    }
    const wordLower = currentWord.toLowerCase();
    currentWord = '';

    if (wordLower === 'set_config') {
      setConfigStage = 1;
    }

    if (parenDepth === 0) {
      if (stmtFirstWord === '') {
        stmtFirstWord = wordLower;
        if (wordLower === 'rollback' || wordLower === 'abort') {
          pendingScsValue = true;
        }
      } else if (stmtFirstWord === 'copy') {
        if (!copySourceDecided) {
          if (copyExpectingSource) {
            if (wordLower === 'stdin') {
              copyIsFromStdin = true;
            }
            copyExpectingSource = false;
            copySourceDecided = true;
          } else if (wordLower === 'to') {
            copyIsFromStdin = false;
            copySourceDecided = true;
          } else if (wordLower === 'from') {
            copyExpectingSource = true;
          }
        }
      } else if (stmtFirstWord === 'set') {
        if (wordLower === 'standard_conforming_strings') {
          sawScsIdent = true;
        } else if (sawScsIdent && wordLower !== 'to') {
          const parsed = parseBooleanSqlSetting(wordLower);
          if (parsed !== null) {
            pendingScsValue = parsed;
          }
          sawScsIdent = false;
        }
      } else if (stmtFirstWord === 'reset') {
        if (wordLower === 'all' || wordLower === 'standard_conforming_strings') {
          pendingScsValue = true;
        }
      } else if (stmtFirstWord === 'discard') {
        if (wordLower === 'all') {
          pendingScsValue = true;
        }
      }
    }
  };

  const evaluateBackslashCommand = (
    rawLine: string,
    hadNewline: boolean,
  ): { ok: true; replacement: string | null } | { ok: false; error: Error } => {
    const cmdLine = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (backslashAtLineStart) {
      const restrictMatch = PG_DUMP_RESTRICT_LINE_RE.exec(cmdLine);
      if (restrictMatch) {
        const key = restrictMatch[1]!;
        if (options.supersedePgDumpRestrict) {
          if (activeDumpRestrictKey !== null) {
            return {
              ok: false,
              error: new Error(
                'Nested or unclosed \\restrict meta-command rejected in plain SQL backup stream',
              ),
            };
          }
          activeDumpRestrictKey = key;
          return {
            ok: true,
            replacement: `-- [backupcert: superseded pg_dump restrict]${hadNewline ? '\n' : ''}`,
          };
        }
        return { ok: true, replacement: null };
      }

      const unrestrictMatch = PG_DUMP_UNRESTRICT_LINE_RE.exec(cmdLine);
      if (unrestrictMatch) {
        const key = unrestrictMatch[1]!;
        if (options.supersedePgDumpRestrict) {
          if (activeDumpRestrictKey === null || activeDumpRestrictKey !== key) {
            return {
              ok: false,
              error: new Error(
                'Unexpected or mismatched \\unrestrict meta-command rejected in plain SQL backup stream',
              ),
            };
          }
          activeDumpRestrictKey = null;
          return {
            ok: true,
            replacement: `-- [backupcert: superseded pg_dump unrestrict]${hadNewline ? '\n' : ''}`,
          };
        }
        return { ok: true, replacement: null };
      }
    }

    const token = extractSafeMetaCommandToken(cmdLine);
    return {
      ok: false,
      error: new Error(
        `Disallowed psql meta-command "${token}" rejected in plain SQL backup stream`,
      ),
    };
  };

  const processText = (
    text: string,
    outParts: string[],
  ): Error | null => {
    let segStart = 0;

    for (let i = 0; i < text.length; i++) {
      const ch = text[i]!;

      if (state === 'copy_data') {
        if (ch === '\n') {
          if (copyLineState === 2 || copyLineState === 3) {
            state = 'normal';
            atLineStart = true;
            inUnquotedIdent = false;
            inNumericLiteral = false;
            copyLineState = 0;
            resetStatementTracking();
          } else {
            copyLineState = 0;
          }
        } else if (copyLineState === 0) {
          copyLineState = ch === '\\' ? 1 : -1;
        } else if (copyLineState === 1) {
          copyLineState = ch === '.' ? 2 : -1;
        } else if (copyLineState === 2) {
          copyLineState = ch === '\r' ? 3 : -1;
        } else {
          copyLineState = -1;
        }
        continue;
      }

      if (state === 'backslash_line') {
        if (ch === '\n') {
          const res = evaluateBackslashCommand(backslashBuf, true);
          if (!res.ok) {
            return res.error;
          }
          if (res.replacement !== null) {
            outParts.push(res.replacement);
          } else {
            outParts.push(`${backslashBuf}\n`);
          }
          backslashBuf = '';
          state = 'normal';
          atLineStart = true;
          inUnquotedIdent = false;
          inNumericLiteral = false;
          segStart = i + 1;
          continue;
        }
        backslashBuf += ch;
        if (backslashBuf.length > MAX_PLAIN_SQL_META_LINE_CHARS) {
          const res = evaluateBackslashCommand(backslashBuf, false);
          return res.ok
            ? new Error('Disallowed psql meta-command rejected in plain SQL backup stream')
            : res.error;
        }
        continue;
      }

      if (state === 'copy_wait_eol') {
        if (ch === '\n') {
          if (pendingDash) {
            pendingDash = false;
            return new Error(
              'Disallowed trailing SQL or tokens on the same line after COPY ... FROM stdin; in plain SQL backup stream',
            );
          }
          copyWaitComment = false;
          state = 'copy_data';
          copyLineState = 0;
          continue;
        }
        if (copyWaitComment) {
          if (ch === '\r') {
            copyWaitComment = false;
          }
          continue;
        }
        if (pendingDash) {
          pendingDash = false;
          if (ch === '-') {
            copyWaitComment = true;
            continue;
          }
          return new Error(
            'Disallowed trailing SQL or tokens on the same line after COPY ... FROM stdin; in plain SQL backup stream',
          );
        }
        if (isPgHorizSpaceChar(ch) || ch === '\r') {
          continue;
        }
        if (ch === '-') {
          pendingDash = true;
          continue;
        }
        if (ch === '\\') {
          if (i > segStart) {
            outParts.push(text.slice(segStart, i));
          }
          backslashAtLineStart = false;
          backslashBuf = '\\';
          state = 'backslash_line';
          segStart = i + 1;
          continue;
        }
        return new Error(
          'Disallowed trailing SQL or tokens on the same line after COPY ... FROM stdin; in plain SQL backup stream',
        );
      }

      if (state === 'line_comment') {
        if (ch === '\n' || ch === '\r') {
          state = 'normal';
          atLineStart = ch === '\n';
          inUnquotedIdent = false;
          inNumericLiteral = false;
          if (ch === '\n') {
            if (quoteContinueState === 'need_newline' || quoteContinueState === 'ready_same_line') {
              quoteContinueState = 'ready_cross_line';
            }
          } else if (quoteContinueState === 'need_newline') {
            quoteContinueState = quoteContinueFromCrossLineEscape
              ? 'ready_cross_line'
              : 'ready_same_line';
          }
        }
        continue;
      }

      if (state === 'block_comment') {
        if (pendingCommentSlash) {
          pendingCommentSlash = false;
          if (ch === '*') {
            blockCommentDepth++;
            continue;
          }
        }
        if (pendingCommentStar) {
          pendingCommentStar = false;
          if (ch === '/') {
            blockCommentDepth--;
            if (blockCommentDepth === 0) {
              state = 'normal';
              inUnquotedIdent = false;
              inNumericLiteral = false;
            }
            continue;
          }
        }
        if (ch === '/') {
          pendingCommentSlash = true;
        } else if (ch === '*') {
          pendingCommentStar = true;
        }
        continue;
      }

      if (state === 'dollar_quote') {
        if (ch === dollarTag[dollarMatchPos]) {
          dollarMatchPos++;
          if (dollarMatchPos === dollarTag.length) {
            if (capturingDollarArg) {
              const contentLen = Math.max(0, dollarArgBuf.length - (dollarTag.length - 1));
              applyCapturedSetConfigArg(dollarArgBuf.slice(0, contentLen));
              capturingDollarArg = false;
              dollarArgBuf = '';
            }
            state = 'normal';
            dollarTag = '';
            dollarMatchPos = 0;
            inUnquotedIdent = false;
            inNumericLiteral = false;
            continue;
          }
        } else {
          dollarMatchPos = ch === '$' ? 1 : 0;
        }
        if (capturingDollarArg && dollarArgBuf.length < 40 + dollarTag.length) {
          dollarArgBuf += ch;
        }
        continue;
      }

      if (state === 'double_quote') {
        if (pendingDoubleQuoteClose) {
          pendingDoubleQuoteClose = false;
          if (ch === '"') {
            if (capturingDoubleQuoteIdent && doubleQuoteIdentBuf.length < 40) {
              doubleQuoteIdentBuf += '"';
            }
            continue;
          }
          if (capturingDoubleQuoteIdent) {
            const lowerIdent = doubleQuoteIdentBuf.toLowerCase();
            if (stmtFirstWord === 'set' && lowerIdent === 'standard_conforming_strings') {
              sawScsIdent = true;
            } else if (stmtFirstWord === 'reset' && lowerIdent === 'standard_conforming_strings') {
              pendingScsValue = true;
            }
            capturingDoubleQuoteIdent = false;
            doubleQuoteIdentBuf = '';
          }
          state = 'normal';
          inUnquotedIdent = false;
          inNumericLiteral = false;
          i--;
          continue;
        }
        if (ch === '"') {
          pendingDoubleQuoteClose = true;
          continue;
        }
        if (capturingDoubleQuoteIdent && doubleQuoteIdentBuf.length < 40) {
          doubleQuoteIdentBuf += ch;
        }
        continue;
      }

      if (state === 'single_quote') {
        if (pendingQuoteBackslash) {
          pendingQuoteBackslash = false;
          if (scsCapturingQuote && scsQuoteBuf.length < 40) scsQuoteBuf += ch;
          if (setConfigCapturingQuote && setConfigArgBuf.length < 40) setConfigArgBuf += ch;
          continue;
        }
        if (pendingSingleQuoteClose) {
          pendingSingleQuoteClose = false;
          if (ch === "'") {
            singleQuoteTrailingBackslashes = 0;
            continue;
          }
          quoteContinueState = 'need_newline';
          quoteContinueIsEscape = explicitEscapeString || crossNewlineEscapeContinuation;
          quoteContinueFromCrossLineEscape = crossNewlineEscapeContinuation;
          if (scsCapturingQuote) {
            quoteContinueScsBuf = scsQuoteBuf;
            scsCapturingQuote = false;
            scsQuoteBuf = '';
          } else {
            quoteContinueScsBuf = null;
          }
          if (setConfigCapturingQuote) {
            quoteContinueSetConfigBuf = setConfigArgBuf;
            setConfigCapturingQuote = false;
            setConfigArgBuf = '';
          } else {
            quoteContinueSetConfigBuf = null;
          }
          state = 'normal';
          explicitEscapeString = false;
          crossNewlineEscapeContinuation = false;
          singleQuoteTrailingBackslashes = 0;
          inUnquotedIdent = false;
          inNumericLiteral = false;
          i--;
          continue;
        }
        if (explicitEscapeString) {
          if (ch === '\\') {
            pendingQuoteBackslash = true;
            continue;
          }
          if (ch === "'") {
            pendingSingleQuoteClose = true;
            continue;
          }
        } else if (crossNewlineEscapeContinuation || !options.supersedePgDumpRestrict) {
          // Structural fail-closed invariant:
          // - On cross-`\n` `E'...'` continuations, psql's line-buffered scanner parses the
          //   continuation segment as `<xq>` while the PostgreSQL server parses it as `<xe>`,
          //   so any odd run of backslashes immediately before `'` diverges in BOTH restrict modes.
          // - In fallback mode (`!supersedePgDumpRestrict`), `standard_conforming_strings=on` vs
          //   `off` can only diverge on an odd run of backslashes immediately before `'` inside a
          //   non-E single-quoted literal.
          if (ch === '\\') {
            singleQuoteTrailingBackslashes++;
            if (scsCapturingQuote && scsQuoteBuf.length < 40) scsQuoteBuf += ch;
            if (setConfigCapturingQuote && setConfigArgBuf.length < 40) setConfigArgBuf += ch;
            continue;
          }
          if (ch === "'") {
            if (singleQuoteTrailingBackslashes % 2 === 1) {
              return new Error(
                crossNewlineEscapeContinuation
                  ? 'Ambiguous backslash before quote in cross-newline escape string continuation rejected in plain SQL backup stream'
                  : 'Ambiguous backslash before quote in non-E single-quoted literal rejected in fallback plain SQL restore mode',
              );
            }
            singleQuoteTrailingBackslashes = 0;
            pendingSingleQuoteClose = true;
            continue;
          }
          singleQuoteTrailingBackslashes = 0;
        } else {
          if (singleQuoteEscape && ch === '\\') {
            pendingQuoteBackslash = true;
            continue;
          }
          if (ch === "'") {
            pendingSingleQuoteClose = true;
            continue;
          }
        }
        if (scsCapturingQuote && scsQuoteBuf.length < 40) {
          scsQuoteBuf += ch;
        }
        if (setConfigCapturingQuote && setConfigArgBuf.length < 40) {
          setConfigArgBuf += ch;
        }
        continue;
      }

      // state === 'normal'
      if (pendingDollar !== null) {
        if (ch === '$') {
          dollarTag = `${pendingDollar}$`;
          pendingDollar = null;
          dollarMatchPos = 0;
          state = 'dollar_quote';
          hasPendingSqlStatement = true;
          atLineStart = false;
          inUnquotedIdent = false;
          inNumericLiteral = false;
          resolveNonStdinCopySource();
          if (setConfigStage === 2 || setConfigStage === 3) {
            capturingDollarArg = true;
            dollarArgBuf = '';
          }
          continue;
        }
        if (pendingDollar.length === 1 ? isSqlIdentStartChar(ch) : isDollarTagPartChar(ch)) {
          if (pendingDollar.length >= MAX_DOLLAR_TAG_CHARS + 1) {
            return new Error(
              'Dollar-quoted string tag exceeded maximum supported length in plain SQL backup stream',
            );
          }
          pendingDollar += ch;
          continue;
        }
        // Not a dollar-quote (e.g. $1 positional parameter) — abandon pendingDollar and re-process `ch`
        pendingDollar = null;
        hasPendingSqlStatement = true;
        resolveNonStdinCopySource();
        inUnquotedIdent = false;
        inNumericLiteral = false;
        i--;
        continue;
      }

      if (pendingDash) {
        pendingDash = false;
        if (ch === '-') {
          state = 'line_comment';
          atLineStart = false;
          continue;
        }
        clearQuoteContinue();
        hasPendingSqlStatement = true;
        resolveNonStdinCopySource();
        i--;
        continue;
      }

      if (pendingSlash) {
        pendingSlash = false;
        if (ch === '*') {
          state = 'block_comment';
          blockCommentDepth = 1;
          pendingCommentSlash = false;
          pendingCommentStar = false;
          atLineStart = false;
          continue;
        }
        hasPendingSqlStatement = true;
        resolveNonStdinCopySource();
        i--;
        continue;
      }

      if (pendingEscapeE) {
        pendingEscapeE = false;
        if (ch === "'") {
          currentWord = '';
          state = 'single_quote';
          hasPendingSqlStatement = true;
          explicitEscapeString = true;
          crossNewlineEscapeContinuation = false;
          singleQuoteEscape = true;
          singleQuoteTrailingBackslashes = 0;
          pendingQuoteBackslash = false;
          pendingSingleQuoteClose = false;
          resolveNonStdinCopySource();
          atLineStart = false;
          inUnquotedIdent = false;
          inNumericLiteral = false;
          if (sawScsIdent) {
            scsCapturingQuote = true;
            scsQuoteBuf = '';
            sawScsIdent = false;
          } else if (setConfigStage === 2 || setConfigStage === 3) {
            setConfigCapturingQuote = true;
            setConfigArgBuf = '';
          }
          continue;
        }
        // The 'E'/'e' was just a regular identifier character; let normal handling continue for `ch`
      }

      if (ch === '\\') {
        finishWord();
        clearQuoteContinue();
        if (i > segStart) {
          outParts.push(text.slice(segStart, i));
        }
        backslashAtLineStart = atLineStart;
        backslashBuf = '\\';
        state = 'backslash_line';
        segStart = i + 1;
        continue;
      }

      if (ch === '\n') {
        finishWord();
        atLineStart = true;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        if (quoteContinueState === 'need_newline' || quoteContinueState === 'ready_same_line') {
          quoteContinueState = 'ready_cross_line';
        }
        continue;
      }

      if (ch === '\r') {
        finishWord();
        inUnquotedIdent = false;
        inNumericLiteral = false;
        if (quoteContinueState === 'need_newline') {
          quoteContinueState = quoteContinueFromCrossLineEscape
            ? 'ready_cross_line'
            : 'ready_same_line';
        }
        continue;
      }

      if (isPgHorizSpaceChar(ch)) {
        finishWord();
        inUnquotedIdent = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === '-') {
        finishWord();
        pendingDash = true;
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === '/') {
        finishWord();
        clearQuoteContinue();
        pendingSlash = true;
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === "'") {
        finishWord();
        const continuingSameLineQuote = quoteContinueState === 'ready_same_line';
        const continuingCrossLineQuote = quoteContinueState === 'ready_cross_line';
        const continuingQuote = continuingSameLineQuote || continuingCrossLineQuote;
        const continuingSameLineEscape = continuingSameLineQuote && quoteContinueIsEscape;
        const continuingCrossLineEscape = continuingCrossLineQuote && quoteContinueIsEscape;
        const resumedScsBuf = continuingQuote ? quoteContinueScsBuf : null;
        const resumedSetConfigBuf = continuingQuote ? quoteContinueSetConfigBuf : null;
        if (continuingQuote) {
          quoteContinueState = 'none';
          quoteContinueIsEscape = false;
          quoteContinueFromCrossLineEscape = false;
          quoteContinueScsBuf = null;
          quoteContinueSetConfigBuf = null;
        } else {
          clearQuoteContinue();
        }
        state = 'single_quote';
        hasPendingSqlStatement = true;
        explicitEscapeString = continuingSameLineEscape;
        crossNewlineEscapeContinuation = continuingCrossLineEscape;
        singleQuoteEscape = continuingSameLineEscape || !standardConformingStrings;
        singleQuoteTrailingBackslashes = 0;
        pendingQuoteBackslash = false;
        pendingSingleQuoteClose = false;
        resolveNonStdinCopySource();
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        if (resumedScsBuf !== null) {
          scsCapturingQuote = true;
          scsQuoteBuf = resumedScsBuf;
        } else if (resumedSetConfigBuf !== null) {
          setConfigCapturingQuote = true;
          setConfigArgBuf = resumedSetConfigBuf;
        } else if (sawScsIdent) {
          scsCapturingQuote = true;
          scsQuoteBuf = '';
          sawScsIdent = false;
        } else if (setConfigStage === 2 || setConfigStage === 3) {
          setConfigCapturingQuote = true;
          setConfigArgBuf = '';
        }
        continue;
      }

      if (ch === '"') {
        finishWord();
        clearQuoteContinue();
        state = 'double_quote';
        hasPendingSqlStatement = true;
        pendingDoubleQuoteClose = false;
        resolveNonStdinCopySource();
        if (parenDepth === 0 && (stmtFirstWord === 'set' || stmtFirstWord === 'reset')) {
          capturingDoubleQuoteIdent = true;
          doubleQuoteIdentBuf = '';
        }
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === '$' && !inUnquotedIdent) {
        finishWord();
        clearQuoteContinue();
        pendingDollar = '$';
        atLineStart = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === '(') {
        finishWord();
        clearQuoteContinue();
        hasPendingSqlStatement = true;
        resolveNonStdinCopySource();
        if (setConfigStage === 1) {
          setConfigStage = 2;
        }
        parenDepth++;
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === ')') {
        finishWord();
        clearQuoteContinue();
        hasPendingSqlStatement = true;
        resolveNonStdinCopySource();
        if (parenDepth > 0) {
          parenDepth--;
        }
        if (setConfigStage > 0) {
          setConfigStage = 0;
        }
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        continue;
      }

      if (ch === ';') {
        finishWord();
        clearQuoteContinue();
        if (pendingScsValue !== null) {
          standardConformingStrings = pendingScsValue;
        }
        const enterCopy = stmtFirstWord === 'copy' && copyIsFromStdin;
        resetStatementTracking();
        atLineStart = false;
        inUnquotedIdent = false;
        inNumericLiteral = false;
        if (enterCopy) {
          state = 'copy_wait_eol';
          copyWaitComment = false;
        }
        continue;
      }

      if (isSqlIdentPartChar(ch)) {
        clearQuoteContinue();
        hasPendingSqlStatement = true;
        const code = ch.charCodeAt(0);
        const isAsciiDigit = code >= 0x30 && code <= 0x39;
        if (!inUnquotedIdent) {
          if (isAsciiDigit) {
            inNumericLiteral = true;
            resolveNonStdinCopySource();
          } else if (inNumericLiteral) {
            // Preserve inNumericLiteral across trailing numeric chars (e.g. `1_0`, `1e5`,
            // `1.e'...'`, `0xe'...'`) so PostgreSQL `numeric` / `numeric_fail` tokens never
            // activate `E'...'` escape-string mode while keeping `inUnquotedIdent = false`
            // so `1e5$tag$` still opens dollar-quotes accurately.
            resolveNonStdinCopySource();
          } else if (isSqlIdentStartChar(ch)) {
            if (ch === 'E' || ch === 'e') {
              pendingEscapeE = true;
            }
            inUnquotedIdent = true;
            inNumericLiteral = false;
          }
        }
        if (currentWord.length < 40) {
          currentWord += ch;
        }
        atLineStart = false;
        continue;
      }

      if (ch === '.') {
        finishWord();
        clearQuoteContinue();
        hasPendingSqlStatement = true;
        resolveNonStdinCopySource();
        atLineStart = false;
        inUnquotedIdent = false;
        // Preserve inNumericLiteral across decimal point (`1.e'...'`, `1.E'...'`, `1_0.e'...'`)
        // so trailing-dot numeric literals never trigger `E'...'` escape-string parsing.
        continue;
      }

      finishWord();
      clearQuoteContinue();
      hasPendingSqlStatement = true;
      resolveNonStdinCopySource();
      atLineStart = false;
      inUnquotedIdent = false;
      inNumericLiteral = false;
    }

    if (state !== 'backslash_line' && segStart < text.length) {
      outParts.push(text.slice(segStart));
    }

    return null;
  };

  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      if (chunk.length === 0) {
        callback();
        return;
      }
      sawAnyData = true;
      let text = decoder.write(chunk);
      if (!checkedBom && text.length > 0) {
        checkedBom = true;
        if (options.supersedePgDumpRestrict && text.charCodeAt(0) === 0xfeff) {
          text = text.slice(1);
        }
      }
      if (!prefixEmitted) {
        prefixEmitted = true;
        if (options.eofPrefix && options.eofPrefix.length > 0) {
          this.push(options.eofPrefix);
        }
      }
      if (text.length === 0) {
        callback();
        return;
      }
      const outParts: string[] = [];
      const err = processText(text, outParts);
      if (err) {
        callback(err);
        return;
      }
      if (outParts.length > 0) {
        this.push(Buffer.from(outParts.join(''), 'utf8'));
      }
      callback();
    },
    flush(callback) {
      const tail = decoder.end();
      const outParts: string[] = [];
      if (tail.length > 0) {
        if (!checkedBom) {
          checkedBom = true;
        }
        if (!prefixEmitted) {
          prefixEmitted = true;
          if (options.eofPrefix && options.eofPrefix.length > 0) {
            this.push(options.eofPrefix);
          }
        }
        const err = processText(tail, outParts);
        if (err) {
          callback(err);
          return;
        }
      }

      // Handle EOF while in backslash_line (file ended without trailing newline)
      if (state === 'backslash_line') {
        const res = evaluateBackslashCommand(backslashBuf, false);
        if (!res.ok) {
          callback(res.error);
          return;
        }
        if (res.replacement !== null) {
          outParts.push(res.replacement);
        } else {
          outParts.push(backslashBuf);
        }
        backslashBuf = '';
        state = 'normal';
      }

      if (state === 'single_quote' && pendingSingleQuoteClose) {
        state = 'normal';
        pendingSingleQuoteClose = false;
      }

      if (state === 'double_quote' && pendingDoubleQuoteClose) {
        state = 'normal';
        pendingDoubleQuoteClose = false;
      }

      if (state === 'single_quote') {
        callback(
          new Error(
            'Unterminated single-quoted string literal before end of plain SQL backup stream',
          ),
        );
        return;
      }

      if (state === 'double_quote') {
        callback(
          new Error(
            'Unterminated double-quoted identifier before end of plain SQL backup stream',
          ),
        );
        return;
      }

      if (state === 'dollar_quote') {
        callback(
          new Error(
            'Unterminated dollar-quoted string literal before end of plain SQL backup stream',
          ),
        );
        return;
      }

      if (state === 'block_comment') {
        callback(
          new Error('Unterminated block comment before end of plain SQL backup stream'),
        );
        return;
      }

      if (state === 'copy_data' && (copyLineState === 2 || copyLineState === 3)) {
        state = 'normal';
      }

      if (state === 'copy_data' || state === 'copy_wait_eol') {
        callback(
          new Error(
            'Unterminated COPY ... FROM stdin block before end of plain SQL backup stream',
          ),
        );
        return;
      }

      if (pendingDollar !== null && pendingDollar.length > 1) {
        callback(
          new Error('Unterminated dollar-quote tag before end of plain SQL backup stream'),
        );
        return;
      }

      if (options.supersedePgDumpRestrict && activeDumpRestrictKey !== null) {
        callback(
          new Error(
            'Unterminated pg_dump \\restrict block before end of plain SQL backup stream',
          ),
        );
        return;
      }

      if (outParts.length > 0) {
        this.push(Buffer.from(outParts.join(''), 'utf8'));
      }
      if (sawAnyData && options.eofTrailer) {
        const trailerBuf =
          typeof options.eofTrailer === 'function'
            ? options.eofTrailer(hasPendingSqlStatement)
            : options.eofTrailer;
        if (trailerBuf.length > 0) {
          this.push(trailerBuf);
        }
      }
      options.onComplete?.();
      callback();
    },
  });
}

export const DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES = 10 * 1024 * 1024 * 1024;
export const DEFAULT_MAX_GZIP_EXPANSION_RATIO = 100;
export const DEFAULT_MIN_GZIP_RATIO_CHECK_BYTES = 16 * 1024 * 1024;

/**
 * Streams bytes from an already-open FileHandle into a writable sink while
 * computing the exact SHA-256 and byte length of the streamed bytes, closing
 * any TOCTOU window between hashing and consuming the backup file. If the sink
 * aborts early (e.g. EPIPE on SQL syntax error), the remaining bytes of the
 * same open FileHandle are hashed via pread so failure reports still record
 * the complete file digest.
 */
export async function streamHandleWithSha256(
  fh: fsp.FileHandle,
  destination: NodeJS.WritableStream,
  options?: {
    gzipped?: boolean;
    validateTarFrames?: boolean;
    maxDecompressedBytes?: number;
    maxExpansionRatio?: number;
    minRatioCheckBytes?: number;
    eofPrefix?: Buffer;
    eofTrailer?: Buffer | ((hasPendingSqlStatement: boolean) => Buffer);
    plainSqlGuard?: { supersedePgDumpRestrict: boolean };
    onError?: (err: Error) => void;
  },
): Promise<{
  abort: () => void;
  getOutputBytes: () => number;
  isCompleted: () => boolean;
  finalize: () => Promise<{ sha256: string; sizeBytes: number }>;
}> {
  const hash = crypto.createHash('sha256');
  let bytesHashed = 0;
  let outputBytes = 0;
  let hashStreamFinished = false;
  let streamCompletedCleanly = false;
  let stopped = false;
  let errorReported = false;

  const maxDecompressedBytes =
    options?.maxDecompressedBytes ?? DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES;
  const maxExpansionRatio = options?.maxExpansionRatio ?? DEFAULT_MAX_GZIP_EXPANSION_RATIO;
  const minRatioCheckBytes = options?.minRatioCheckBytes ?? DEFAULT_MIN_GZIP_RATIO_CHECK_BYTES;

  const { stream: fileStream, waitIdle } = createNonClosingHandleReadStream(fh);
  const gunzipStream = options?.gzipped ? zlib.createGunzip({ chunkSize: 64 * 1024 }) : null;
  const sqlGuard = options?.plainSqlGuard
    ? createPlainSqlRestoreGuard({
        supersedePgDumpRestrict: options.plainSqlGuard.supersedePgDumpRestrict,
        eofPrefix: options.eofPrefix,
        eofTrailer: options.eofTrailer,
        onComplete: () => {
          if (!stopped && !errorReported && hashStreamFinished) {
            streamCompletedCleanly = true;
          }
        },
      })
    : null;
  const tarValidator =
    options?.validateTarFrames && !gunzipStream && !sqlGuard
      ? createTarFrameValidatorTransform({
          onValidatedEof: () => {
            if (!stopped && !errorReported && hashStreamFinished) {
              streamCompletedCleanly = true;
            }
          },
        })
      : null;
  const hashingTap = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      if (stopped) {
        callback();
        return;
      }
      hash.update(chunk);
      bytesHashed += chunk.length;
      if (!options?.gzipped) {
        outputBytes += chunk.length;
      }
      callback(null, chunk);
    },
    flush(callback) {
      if (!stopped && !errorReported) {
        hashStreamFinished = true;
        if (!gunzipStream && !sqlGuard && !tarValidator) {
          streamCompletedCleanly = true;
          if (options?.eofTrailer && outputBytes > 0) {
            const trailerBuf =
              typeof options.eofTrailer === 'function'
                ? options.eofTrailer(true)
                : options.eofTrailer;
            this.push(trailerBuf);
          }
        }
      }
      callback();
    },
  });

  // For gzipped streams, inspect up to the first 512 decompressed bytes before
  // forwarding to psql so binary archives (PGDMP/tar with full 512-byte header checksum/nested gzip)
  // and 0-byte decompressed payloads never reach psql or emit a false PASS, and enforce
  // bounded decompressed output + extreme expansion-ratio circuit breaking against
  // gzip decompression bombs.
  let gzipGuard: Transform | null = null;
  if (gunzipStream) {
    const GZIP_HEAD_INSPECT_BYTES = 512;
    let inspectedHeader = false;
    const headChunks: Buffer[] = [];
    let headLen = 0;

    gzipGuard = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        if (stopped) {
          callback();
          return;
        }
        outputBytes += chunk.length;
        if (outputBytes > maxDecompressedBytes) {
          stopped = true;
          callback(
            new Error(
              `Gzip decompression aborted: decompressed payload exceeded safety limit of ${maxDecompressedBytes} bytes`,
            ),
          );
          return;
        }
        if (outputBytes >= minRatioCheckBytes) {
          const compressedSoFar = Math.max(1, bytesHashed);
          const ratio = outputBytes / compressedSoFar;
          if (ratio > maxExpansionRatio) {
            stopped = true;
            callback(
              new Error(
                `Gzip decompression aborted: expansion ratio (${Math.round(ratio)}x at ${outputBytes} bytes) exceeded safety threshold (${maxExpansionRatio}x)`,
              ),
            );
            return;
          }
        }
        if (inspectedHeader) {
          callback(null, chunk);
          return;
        }
        headChunks.push(chunk);
        headLen += chunk.length;
        if (headLen >= GZIP_HEAD_INSPECT_BYTES) {
          const combined = Buffer.concat(headChunks);
          headChunks.length = 0;
          try {
            assertSupportedDecompressedGzipPayload(combined);
          } catch (err) {
            stopped = true;
            callback(err instanceof Error ? err : new Error(String(err)));
            return;
          }
          inspectedHeader = true;
          callback(null, combined);
          return;
        }
        callback();
      },
      flush(callback) {
        if (stopped) {
          callback();
          return;
        }
        if (outputBytes === 0) {
          stopped = true;
          callback(new Error('Gzipped SQL backup decompressed to 0 bytes (empty payload)'));
          return;
        }
        if (!inspectedHeader && headChunks.length > 0) {
          const combined = Buffer.concat(headChunks);
          headChunks.length = 0;
          try {
            assertSupportedDecompressedGzipPayload(combined);
          } catch (err) {
            stopped = true;
            callback(err instanceof Error ? err : new Error(String(err)));
            return;
          }
          inspectedHeader = true;
          this.push(combined);
        }
        // Fail closed if Node zlib.createGunzip() ended early before consuming every
        // hashed compressed byte (e.g. trailing 0x00 bytes or a corrupted second member).
        if (!hashStreamFinished || bytesHashed <= 0 || gunzipStream.bytesWritten !== bytesHashed) {
          stopped = true;
          callback(
            new Error(
              `Gzip decompression integrity error: decompressor stopped after consuming ${gunzipStream.bytesWritten} of ${bytesHashed} compressed bytes (trailing zero-padding corruption, trailing garbage, or corrupted multi-member stream)`,
            ),
          );
          return;
        }
        if (!stopped && !errorReported && hashStreamFinished && !sqlGuard) {
          streamCompletedCleanly = true;
          if (options?.eofTrailer && outputBytes > 0) {
            const trailerBuf =
              typeof options.eofTrailer === 'function'
                ? options.eofTrailer(true)
                : options.eofTrailer;
            this.push(trailerBuf);
          }
        }
        callback();
      },
    });
  }

  const abort = () => {
    stopped = true;
    fileStream.unpipe();
    hashingTap.unpipe();
    if (gunzipStream) {
      gunzipStream.unpipe();
    }
    if (gzipGuard) {
      gzipGuard.unpipe();
    }
    if (sqlGuard) {
      sqlGuard.unpipe();
    }
    if (tarValidator) {
      tarValidator.unpipe();
    }
    fileStream.destroy();
    hashingTap.destroy();
    if (gunzipStream) {
      gunzipStream.destroy();
    }
    if (gzipGuard) {
      gzipGuard.destroy();
    }
    if (sqlGuard) {
      sqlGuard.destroy();
    }
    if (tarValidator) {
      tarValidator.destroy();
    }
  };

  const reportError = (err: Error) => {
    streamCompletedCleanly = false;
    abort();
    if (!errorReported) {
      errorReported = true;
      options?.onError?.(err);
    }
  };

  fileStream.on('error', (err) => {
    reportError(err);
  });

  hashingTap.on('error', (err) => {
    reportError(err);
  });

  if (sqlGuard) {
    sqlGuard.on('error', (err) => {
      reportError(err);
    });
  }

  if (gunzipStream && gzipGuard) {
    gunzipStream.on('error', (err) => {
      reportError(new Error(`Failed to decompress gzipped SQL backup: ${err.message}`));
    });
    gzipGuard.on('error', (err) => {
      reportError(err);
    });
    if (sqlGuard) {
      fileStream.pipe(hashingTap).pipe(gunzipStream).pipe(gzipGuard).pipe(sqlGuard).pipe(destination);
    } else {
      fileStream.pipe(hashingTap).pipe(gunzipStream).pipe(gzipGuard).pipe(destination);
    }
  } else if (sqlGuard) {
    fileStream.pipe(hashingTap).pipe(sqlGuard).pipe(destination);
  } else if (tarValidator) {
    tarValidator.on('error', (err) => {
      reportError(err);
    });
    fileStream.pipe(hashingTap).pipe(tarValidator).pipe(destination);
  } else {
    fileStream.pipe(hashingTap).pipe(destination);
  }

  return {
    abort,
    getOutputBytes: () => outputBytes,
    isCompleted: () => streamCompletedCleanly,
    finalize: async () => {
      await waitIdle();
      if (hashStreamFinished) {
        return {
          sha256: hash.digest('hex'),
          sizeBytes: bytesHashed,
        };
      }
      stopped = true;
      return finishHashFromHandle(fh, hash, bytesHashed);
    },
  };
}

export function formatExpectedEofSentinelLine(eofSentinel: string): string {
  return `${eofSentinel} 1`;
}

export function buildPlainSqlEofTrailer(
  eofSentinel: string,
  options?: { flushPendingStatement?: boolean },
): Buffer {
  const flushPrefix = options?.flushPendingStatement === false ? '\n' : '\n;\n';
  return Buffer.from(
    `${flushPrefix}DISCARD ALL;\n\\echo ${eofSentinel} :ON_ERROR_STOP\n`,
    'utf8',
  );
}

const PSQL_RAW_STDERR_ERROR_LINE_RE =
  /^(?:(?:ERROR|FATAL|PANIC):|psql:(?:[^\r\n:]{0,256}:\d+:)?\s{0,16}(?:ERROR|FATAL|PANIC|error):)/;

/**
 * Detects top-level or `psql:`-prefixed PostgreSQL `ERROR:`, `FATAL:`, `PANIC:`,
 * or `psql: ... error:` diagnostic lines on raw stderr. Evaluated per-line during
 * streaming so 2 MiB stderr buffer truncation cannot mask errors on exit-0 restores.
 */
export function isPsqlRawStderrErrorLine(line: string): boolean {
  return PSQL_RAW_STDERR_ERROR_LINE_RE.test(line.slice(0, MAX_HEADER_SCAN_CHARS));
}

export function hasTrailingEofSentinel(stdoutTail: string, sentinel: string): boolean {
  const lines = stdoutTail.replace(/\r\n?/g, '\n').split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i] ?? '';
    if (line.length === 0) {
      continue;
    }
    return line === sentinel;
  }
  return false;
}

const MAX_STREAM_STDOUT_TAIL_BYTES = 64 * 1024;

async function streamHandleToDocker(
  fh: fsp.FileHandle,
  dockerArgs: string[],
  options: {
    env?: NodeJS.ProcessEnv;
    gzipped: boolean;
    validateTarFrames?: boolean;
    eofPrefix?: Buffer;
    eofTrailer?: Buffer | ((hasPendingSqlStatement: boolean) => Buffer);
    expectedEofLine?: string;
    plainSqlGuard?: { supersedePgDumpRestrict: boolean };
    failOnStderrPgError?: boolean;
    timeoutMs: number;
    timeoutLabel: string;
  },
): Promise<ExecResult & { sha256: string; sizeBytes: number; outputBytes: number }> {
  if (options.timeoutMs <= 0) {
    throw new TimeoutError(`${options.timeoutLabel} exceeded remaining timeout budget`);
  }

  return new Promise((resolve, reject) => {
    const child = spawn('docker', dockerArgs, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: buildSanitizedDockerEnv(options.env),
    });

    // Bounded rolling tail buffer so arbitrarily large psql stdout cannot OOM or drop the trailing EOF sentinel.
    const stdoutTailChunks: Buffer[] = [];
    let stdoutTailBytes = 0;
    const stderrChunks: Buffer[] = [];
    let stderrBytes = 0;
    let stderrTruncated = false;
    let rawStderrHadPgError = false;
    let rawStderrLineHead = '';
    let rawStderrLineCapped = false;
    const stderrLineDecoder = new StringDecoder('utf8');
    let timedOut = false;
    let streamError: Error | null = null;
    let stdinBrokenPipe = false;
    const maxCapture = 2 * 1024 * 1024;

    const scanRawStderrText = (text: string): void => {
      if (rawStderrHadPgError || text.length === 0) {
        return;
      }
      for (let i = 0; i < text.length; i++) {
        const ch = text[i]!;
        if (ch === '\n' || ch === '\r') {
          if (rawStderrLineHead.length > 0 && isPsqlRawStderrErrorLine(rawStderrLineHead)) {
            rawStderrHadPgError = true;
            return;
          }
          rawStderrLineHead = '';
          rawStderrLineCapped = false;
          continue;
        }
        if (!rawStderrLineCapped) {
          rawStderrLineHead += ch;
          if (rawStderrLineHead.length >= MAX_HEADER_SCAN_CHARS) {
            rawStderrLineCapped = true;
            if (isPsqlRawStderrErrorLine(rawStderrLineHead)) {
              rawStderrHadPgError = true;
              return;
            }
          }
        }
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, clampTimeoutMs(options.timeoutMs));

    child.stdout.on('data', (chunk: Buffer) => {
      if (chunk.length === 0) {
        return;
      }
      if (chunk.length >= MAX_STREAM_STDOUT_TAIL_BYTES) {
        stdoutTailChunks.length = 0;
        stdoutTailChunks.push(chunk.subarray(chunk.length - MAX_STREAM_STDOUT_TAIL_BYTES));
        stdoutTailBytes = MAX_STREAM_STDOUT_TAIL_BYTES;
        return;
      }
      stdoutTailChunks.push(chunk);
      stdoutTailBytes += chunk.length;
      while (stdoutTailBytes > MAX_STREAM_STDOUT_TAIL_BYTES && stdoutTailChunks.length > 1) {
        const head = stdoutTailChunks[0]!;
        if (stdoutTailBytes - head.length >= MAX_STREAM_STDOUT_TAIL_BYTES) {
          stdoutTailChunks.shift();
          stdoutTailBytes -= head.length;
        } else {
          const excess = stdoutTailBytes - MAX_STREAM_STDOUT_TAIL_BYTES;
          stdoutTailChunks[0] = head.subarray(excess);
          stdoutTailBytes -= excess;
        }
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (options.failOnStderrPgError && !rawStderrHadPgError) {
        scanRawStderrText(stderrLineDecoder.write(chunk));
      }
      if (stderrBytes < maxCapture) {
        const remaining = maxCapture - stderrBytes;
        if (chunk.length <= remaining) {
          stderrChunks.push(chunk);
          stderrBytes += chunk.length;
        } else {
          stderrChunks.push(chunk.subarray(0, remaining));
          stderrBytes += remaining;
          stderrTruncated = true;
        }
      } else {
        stderrTruncated = true;
      }
    });

    const streamerPromise = streamHandleWithSha256(fh, child.stdin, {
      gzipped: options.gzipped,
      validateTarFrames: options.validateTarFrames,
      eofPrefix: options.eofPrefix,
      eofTrailer: options.eofTrailer,
      plainSqlGuard: options.plainSqlGuard,
      onError: (err) => {
        if (!streamError) {
          streamError = err;
        }
        child.stdin.end();
        child.kill('SIGTERM');
      },
    });

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EPIPE' || err.code === 'ERR_STREAM_DESTROYED') {
        stdinBrokenPipe = true;
        void streamerPromise.then((s) => s.abort());
      } else {
        if (!streamError) {
          streamError = err;
        }
        void streamerPromise.then((s) => s.abort());
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      void streamerPromise.then((s) => s.abort());
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (options.failOnStderrPgError && !rawStderrHadPgError) {
        scanRawStderrText(stderrLineDecoder.end());
        if (rawStderrLineHead.length > 0 && isPsqlRawStderrErrorLine(rawStderrLineHead)) {
          rawStderrHadPgError = true;
        }
      }
      void streamerPromise
        .then(async (streamer) => {
          const completed = streamer.isCompleted();
          const stdinCompleted =
            !stdinBrokenPipe && child.stdin.writableEnded && child.stdin.writableLength === 0;
          streamer.abort();
          if (timedOut) {
            reject(new TimeoutError(`${options.timeoutLabel} timed out after ${options.timeoutMs}ms`));
            return;
          }
          const digest = await streamer.finalize();
          const outputBytes = streamer.getOutputBytes();
          const stdoutTail = Buffer.concat(stdoutTailChunks).toString('utf8');
          if (streamError) {
            resolve({
              exitCode: code && code !== 0 ? code : 1,
              stdout: stdoutTail,
              stderr: `${streamError.message}\n${Buffer.concat(stderrChunks).toString('utf8')}`.trim(),
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          if (code === 0 && options.failOnStderrPgError && rawStderrHadPgError) {
            const detail =
              'Restore process exited 0 despite PostgreSQL ERROR/FATAL/PANIC reported on stderr';
            const existingStderr = Buffer.concat(stderrChunks).toString('utf8').trim();
            resolve({
              exitCode: 1,
              stdout: stdoutTail,
              stderr: existingStderr ? `${existingStderr}\n${detail}` : detail,
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          if (code === 0 && (!completed || !stdinCompleted)) {
            const detail = 'Restore process exited before consuming the entire backup stream';
            const existingStderr = Buffer.concat(stderrChunks).toString('utf8').trim();
            resolve({
              exitCode: 1,
              stdout: stdoutTail,
              stderr: existingStderr ? `${existingStderr}\n${detail}` : detail,
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          if (
            code === 0 &&
            options.expectedEofLine &&
            outputBytes > 0 &&
            !hasTrailingEofSentinel(stdoutTail, options.expectedEofLine)
          ) {
            const detail =
              'Restore process exited without confirming end-of-stream EOF sentinel and ON_ERROR_STOP=1 (early \\q exit, ON_ERROR_STOP override, open transaction, unterminated COPY/quote/comment, or truncated stream)';
            const existingStderr = Buffer.concat(stderrChunks).toString('utf8').trim();
            resolve({
              exitCode: 1,
              stdout: stdoutTail,
              stderr: existingStderr ? `${existingStderr}\n${detail}` : detail,
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          resolve({
            exitCode: code ?? 1,
            stdout: stdoutTail,
            stderr: Buffer.concat(stderrChunks).toString('utf8'),
            stderrTruncated,
            ...digest,
            outputBytes,
          });
        })
        .catch(reject);
    });
  });
}

export async function checkDockerAvailable(): Promise<string> {
  try {
    const { stdout } = await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      timeout: 15000,
      env: buildSanitizedDockerEnv(),
    });
    return stdout.trim();
  } catch (err) {
    const e = err as NodeJS.ErrnoException & { stderr?: string };
    const detail = e.stderr?.trim() || e.message;
    throw new DockerUnavailableError(
      `Docker is not available or the Docker daemon is not running. Start Docker and try again. (${detail})`,
    );
  }
}

export interface EphemeralContainer {
  containerId: string;
  containerName: string;
  password: string;
  roUser?: string;
  roPassword?: string;
  supportsEventTriggersGuc?: boolean;
}

const UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE =
  /FATAL:\s+unrecognized configuration parameter "event_triggers"/i;

function getContainerSecrets(container: EphemeralContainer): string[] {
  const secrets = [container.password];
  if (container.roPassword) {
    secrets.push(container.roPassword);
  }
  return secrets;
}

export const CONTAINER_PIDS_LIMIT = 256;
export const CONTAINER_MEMORY_LIMIT = '1g';
export const CONTAINER_MEMORY_SWAP_LIMIT = '1g';
export const CONTAINER_REQUIRED_CAPS = [
  'CHOWN',
  'DAC_OVERRIDE',
  'FOWNER',
  'SETGID',
  'SETUID',
] as const;

const ALPINE_IMAGE_TAG_RE = /(?:^|[-._])alpine(?:$|[-._0-9])/i;
const NEGATED_ALPINE_TAG_RE = /(?:^|[-._])(?:non|not|no|without)[-._]alpine(?:$|[-._0-9])/i;
const GLIBC_DISTRO_TAG_RE =
  /(?:^|[-._])(?:bookworm|bullseye|trixie|buster|sid|debian|ubuntu|glibc|noble|jammy|focal|rhel|ubi\d*|centos|fedora|rocky|alma)(?:$|[-._0-9])/i;

/**
 * Returns true when a Docker image reference explicitly carries an Alpine/musl tag
 * (e.g. `postgres:16-alpine`, `postgres:17-alpine3.21`, `postgis/postgis:16-3.4-alpine`),
 * rejecting negated tags (`non-alpine`, `not-alpine`, `no-alpine`) and hybrid glibc tags
 * (`alpine-bookworm`, `alpine-debian`, `alpine-ubuntu`, `alpine-glibc`, etc.).
 * Alpine/musl images are unaffected by glibc CVE-2026-136270.
 */
export function isAlpinePostgresImage(pgImage: string): boolean {
  if (!isValidDockerImageRef(pgImage)) {
    return false;
  }
  const trimmed = pgImage.trim();
  const withoutDigest = trimmed.split('@')[0] ?? '';
  const lastSlash = withoutDigest.lastIndexOf('/');
  const lastSegment = lastSlash === -1 ? withoutDigest : withoutDigest.slice(lastSlash + 1);
  const colonIdx = lastSegment.indexOf(':');
  if (colonIdx === -1) {
    return false;
  }
  const tag = lastSegment.slice(colonIdx + 1);
  if (tag.length === 0 || !ALPINE_IMAGE_TAG_RE.test(tag)) {
    return false;
  }
  if (NEGATED_ALPINE_TAG_RE.test(tag) || GLIBC_DISTRO_TAG_RE.test(tag)) {
    return false;
  }
  return true;
}

/**
 * Returns a non-breaking security warning when a custom `--pg-image` does not use an
 * Alpine/musl tag, alerting operators to glibc CVE-2026-136270 requirements for
 * Debian-based `postgres` / `postgis` images.
 */
export function getNonAlpineImageWarning(pgImage: string): string | null {
  if (isAlpinePostgresImage(pgImage)) {
    return null;
  }
  const safeImage = stripUnsafeControlAndBidi(pgImage.trim());
  return (
    `Custom --pg-image "${safeImage}" does not use an Alpine/musl tag. ` +
    'Debian/glibc-based PostgreSQL and PostGIS images are exposed to CVE-2026-136270 ' +
    'unless built with glibc patched on or after 2026-12-08. BackupCert enforces ' +
    '--security-opt=no-new-privileges:true and --cap-drop=ALL, and recommends using a ' +
    `postgres:*-alpine image (default: ${DEFAULT_PG_IMAGE}).`
  );
}

/**
 * Builds hardened `docker run` arguments for ephemeral restore containers.
 * Unconditionally enforces `--network none`, `--security-opt=no-new-privileges:true`
 * (blocking setuid escalation such as `su` under CVE-2026-136270 even for custom glibc
 * images), `--cap-drop=ALL`, resource limits, and minimal environment forwarding
 * (never forwarding `OUTPUT_CHARSET` or `LANGUAGE`).
 */
export function buildDockerRunArgs(params: {
  pgImage: string;
  keepContainer: boolean;
  containerName: string;
}): string[] {
  if (!isValidDockerImageRef(params.pgImage)) {
    throw new Error(`Invalid PostgreSQL Docker image "${params.pgImage}"`);
  }
  const image = params.pgImage.trim();

  return [
    'run',
    '-d',
    ...(params.keepContainer ? [] : ['--rm']),
    '--name',
    params.containerName,
    '--network',
    'none',
    '--security-opt=no-new-privileges:true',
    '--cap-drop=ALL',
    ...CONTAINER_REQUIRED_CAPS.flatMap((cap) => ['--cap-add', cap]),
    '--pids-limit',
    String(CONTAINER_PIDS_LIMIT),
    '--memory',
    CONTAINER_MEMORY_LIMIT,
    '--memory-swap',
    CONTAINER_MEMORY_SWAP_LIMIT,
    '--label',
    'managed-by=backupcert',
    '-e',
    'POSTGRES_PASSWORD',
    '-e',
    `POSTGRES_USER=${PG_USER}`,
    '-e',
    `POSTGRES_DB=${PG_DB}`,
    image,
  ];
}

export async function startEphemeralPostgres(
  pgImage: string,
  keepContainer: boolean,
  timeoutMs: number,
  containerName = generateContainerName(),
): Promise<EphemeralContainer> {
  const password = crypto.randomBytes(24).toString('hex');
  const args = buildDockerRunArgs({ pgImage, keepContainer, containerName });

  const result = await runProcess('docker', args, {
    timeoutMs,
    env: { POSTGRES_PASSWORD: password },
  });
  if (result.exitCode !== 0) {
    const cleanedErr = sanitizeStderr(result.stderr, [password], {
      truncated: result.stderrTruncated,
    });
    throw new Error(`Failed to start ephemeral PostgreSQL container (${pgImage}): ${cleanedErr}`);
  }

  const containerId = result.stdout.trim();
  if (!containerId) {
    throw new Error('Docker did not return a container ID');
  }

  return {
    containerId,
    containerName,
    password,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, clampTimeoutMs(ms)));
}

export async function waitForPostgresReady(
  container: EphemeralContainer,
  deadlineMs: number,
): Promise<void> {
  while (true) {
    const remaining = remainingTimeoutMs(deadlineMs);
    // Check TCP loopback readiness to avoid the initdb Unix-socket false-ready window
    const ready = await runProcess(
      'docker',
      [
        'exec',
        '-u',
        PG_USER,
        container.containerId,
        'pg_isready',
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
      ],
      { timeoutMs: Math.min(5000, remaining) },
    );

    if (ready.exitCode === 0) {
      const probeRemaining = remainingTimeoutMs(deadlineMs);
      const probe = await runProcess(
        'docker',
        [
          'exec',
          '-u',
          PG_USER,
          '-e',
          'PGPASSWORD',
          '-e',
          'PGOPTIONS=-c role=none',
          container.containerId,
          'psql',
          '-h',
          '127.0.0.1',
          '-U',
          PG_USER,
          '-d',
          PG_DB,
          '-X',
          '-q',
          '-t',
          '-A',
          '-c',
          'SELECT 1',
        ],
        {
          timeoutMs: Math.min(5000, probeRemaining),
          env: { PGPASSWORD: container.password },
        },
      );

      if (probe.exitCode === 0 && probe.stdout.trim() === '1') {
        return;
      }
    }

    // Check if container exited unexpectedly
    const stateRemaining = remainingTimeoutMs(deadlineMs);
    const state = await runProcess(
      'docker',
      ['inspect', '--format', '{{.State.Running}}', container.containerId],
      { timeoutMs: Math.min(5000, stateRemaining) },
    );
    if (state.exitCode !== 0 || state.stdout.trim() !== 'true') {
      throw new Error('Ephemeral PostgreSQL container stopped unexpectedly during startup');
    }

    const sleepRemaining = remainingTimeoutMs(deadlineMs);
    await sleep(Math.min(250, sleepRemaining));
  }
}

export interface RestoreInvocationSpec {
  tool: RestoreTool;
  flags: readonly string[];
  exitOnError: boolean;
  noOwner: boolean;
  noPrivileges: boolean;
}

/**
 * Single source of truth for restore tool selection and enforced strict/isolated
 * flags so runtime execution and signed compliance provenance can never drift.
 */
export function buildRestoreInvocationSpec(format: BackupFormat): RestoreInvocationSpec {
  if (format === 'plain' || format === 'plain-gz') {
    return {
      tool: 'psql',
      flags: ['-X', '-v', 'ON_ERROR_STOP=1'],
      exitOnError: true,
      noOwner: false,
      noPrivileges: false,
    };
  }
  const formatFlag = format === 'custom' ? '--format=c' : '--format=t';
  return {
    tool: 'pg_restore',
    flags: [formatFlag, '--no-owner', '--no-privileges', '--exit-on-error'],
    exitOnError: true,
    noOwner: true,
    noPrivileges: true,
  };
}

const RESTORE_DIAGNOSTIC_HINTS = new Map<RestoreDiagnosticCode, string>([
  [
    'missing_extension_or_search_path',
    'PostgreSQL could not resolve a required extension, type, function, operator, or access method (often caused by missing extensions in the target --pg-image or pg_dump setting search_path to empty). Use a PostgreSQL image containing the required extensions or verify schema-qualified object references in the dump.',
  ],
  [
    'missing_role_or_ownership',
    'The backup references a source database role or ownership statement that does not exist in the isolated PostgreSQL container (common in plain SQL dumps from managed providers such as AWS RDS, Supabase, or CloudNativePG). Prefer custom-format dumps (pg_dump -Fc) so BackupCert can isolate ownership with --no-owner --no-privileges, or generate plain SQL dumps with --no-owner --no-privileges.',
  ],
  [
    'timescaledb_compressed_hypertable',
    'The backup triggered a TimescaleDB compressed hypertable restore restriction. Use a compatible TimescaleDB target image and follow TimescaleDB backup/restore guidance (for example, pre-restore/post-restore hooks or decompressing chunks before restore).',
  ],
  [
    'pg_version_mismatch',
    'The backup was created by a newer PostgreSQL major version than the target --pg-image container. Re-run backupcert verify with a matching or newer PostgreSQL image via --pg-image.',
  ],
]);

const PG_RESTORE_ARCHIVER_VERSION_RE =
  /^pg_restore:\s{1,4}\[archiver\]\s{1,4}unsupported version \([^)\n]{1,32}\) in file header/i;

const MISSING_EXTENSION_OR_SEARCH_PATH_RES: readonly RegExp[] = [
  /^extension "(?:[^"\n]|""){1,128}" is not available\b/i,
  /^could not open extension control file\b/i,
  /^could not access file "\$libdir\/[^"\n]{1,128}"/i,
  /^type "(?:[^"\n]|""){1,128}" does not exist\b/i,
  /^function [^\n]{1,256} does not exist\b/i,
  /^operator does not exist:/i,
  /^operator class "(?:[^"\n]|""){1,128}" does not exist\b/i,
  /^access method "(?:[^"\n]|""){1,128}" does not exist\b/i,
];

const MISSING_ROLE_OR_OWNERSHIP_RES: readonly RegExp[] = [
  /^role "(?:[^"\n]|""){1,128}" does not exist\b/i,
  /^must be member of role "(?:[^"\n]|""){1,128}"/i,
  /^must be owner of (?:table|relation|schema|sequence|function|procedure|view|materialized view|type|domain|extension|index|trigger|aggregate|language|foreign-data wrapper|server)\b/i,
];

const TIMESCALEDB_COMPRESSED_HYPERTABLE_RES: readonly RegExp[] = [
  /operation not supported on hypertables? that have compression enabled/i,
  /cannot (?:insert|update|delete|modify)[^\n]{0,128}compressed chunk/i,
  /hypertable[^\n]{0,128}compression enabled/i,
];

const PG_VERSION_MISMATCH_RES: readonly RegExp[] = [
  /unsupported version \([^)\n]{1,32}\) in file header/i,
  /^unrecognized configuration parameter "(?:transaction_timeout|idle_session_timeout|default_table_access_method|restrict_key)"/i,
  /invalid command \\restrict/i,
];

const PG_PSQL_INVALID_RESTRICT_RE =
  /^(?:psql:(?:[^\r\n:]{0,256}:\d+:)?\s{0,16}(?:error:\s{0,16})?)?invalid command \\restrict\b/i;

/**
 * Classifies verified PostgreSQL restore failure classes strictly from already-sanitized
 * stderr (`sanitizedStderr`). Emits ONLY static allowlisted codes and static remediation
 * hints — never interpolating raw stderr, identifiers, or row data — and ignores any
 * redacted, DETAIL, CONTEXT, or statement lines so fail-closed PII blocks can never
 * leak or spoof diagnostics.
 */
export function classifyRestoreDiagnostics(sanitizedStderr: string): RestoreFailureDiagnostic[] {
  if (!sanitizedStderr || sanitizedStderr.trim().length === 0) {
    return [];
  }

  const matched = new Set<RestoreDiagnosticCode>();
  const lines = sanitizedStderr.replace(/\r\n?/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (line.length === 0 || line.includes('[REDACTED]')) {
      continue;
    }

    const lineHead = line.slice(0, MAX_HEADER_SCAN_CHARS);
    if (PG_RESTORE_ARCHIVER_VERSION_RE.test(lineHead) || PG_PSQL_INVALID_RESTRICT_RE.test(lineHead)) {
      matched.add('pg_version_mismatch');
      continue;
    }

    const parsed = parsePgDiagnosticLine(line, 'none');
    if (
      parsed.kind !== 'diagnostic' ||
      (parsed.tag !== 'ERROR' && parsed.tag !== 'FATAL' && parsed.tag !== 'PANIC')
    ) {
      continue;
    }

    const bodyWindow = parsed.body.slice(0, MAX_HEADER_SCAN_CHARS);

    if (MISSING_EXTENSION_OR_SEARCH_PATH_RES.some((re) => re.test(bodyWindow))) {
      matched.add('missing_extension_or_search_path');
    }
    if (MISSING_ROLE_OR_OWNERSHIP_RES.some((re) => re.test(bodyWindow))) {
      matched.add('missing_role_or_ownership');
    }
    if (TIMESCALEDB_COMPRESSED_HYPERTABLE_RES.some((re) => re.test(bodyWindow))) {
      matched.add('timescaledb_compressed_hypertable');
    }
    if (PG_VERSION_MISMATCH_RES.some((re) => re.test(bodyWindow))) {
      matched.add('pg_version_mismatch');
    }
  }

  const diagnostics: RestoreFailureDiagnostic[] = [];
  for (const [code, hint] of RESTORE_DIAGNOSTIC_HINTS) {
    if (matched.has(code)) {
      diagnostics.push({ code, hint });
    }
  }
  return diagnostics;
}

export interface RestoreBackupResult {
  success: boolean;
  exitCode: number;
  errorSummary: string | null;
  tool: RestoreTool;
  flags: string[];
  exitOnError: boolean;
  noOwner: boolean;
  noPrivileges: boolean;
  diagnostics: RestoreFailureDiagnostic[];
  sha256: string;
  sizeBytes: number;
}

export const PSQL_RESTRICT_REQUIRED_ERROR_SUMMARY =
  'Plain SQL / .sql.gz restore refused (fail-closed): target --pg-image psql does not support native \\restrict meta-command locking (CVE-2025-8714). Upgrade --pg-image to a patched PostgreSQL release (13.22+, 14.19+, 15.14+, 16.10+, 17.6+, 18+) or use custom/tar dump format (pg_dump -Fc or -Ft) to restore via pg_restore.';

export const PSQL_RESTRICT_REQUIRED_DIAGNOSTIC_HINT =
  'Plain SQL / .sql.gz restores require a patched PostgreSQL --pg-image whose psql binary enforces native \\restrict meta-command locking (CVE-2025-8714: PostgreSQL 13.22+, 14.19+, 15.14+, 16.10+, 17.6+, or 18+). Upgrade --pg-image or switch to custom/tar backup format (pg_dump -Fc or -Ft) so BackupCert restores via pg_restore.';

/**
 * Probes whether the container's `psql` binary enforces native `\restrict` / `\unrestrict`
 * meta-command locking (PostgreSQL 13.22+, 14.19+, 15.14+, 16.10+, 17.6+, 18+, 19+).
 * Verifies that a meta-command inside `\restrict` is actually suppressed before `\unrestrict`.
 */
export async function probePsqlRestrictSupport(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<boolean> {
  const probeKey = `bcprobe${crypto.randomBytes(8).toString('hex')}`;
  const blockedMarker = `bc_blocked_${crypto.randomBytes(6).toString('hex')}`;
  const ackMarker = `bc_ack_${crypto.randomBytes(6).toString('hex')}`;
  const probeScript = `\\restrict ${probeKey}\n\\echo ${blockedMarker}\n\\unrestrict ${probeKey}\n\\echo ${ackMarker}\n`;
  try {
    const res = await runProcess(
      'docker',
      [
        'exec',
        '-i',
        '-u',
        PG_USER,
        '-e',
        'PGPASSWORD',
        container.containerId,
        'psql',
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
        '-X',
        '-q',
      ],
      {
        timeoutMs: Math.min(10000, timeoutMs),
        env: { PGPASSWORD: container.password },
        stdinText: probeScript,
      },
    );
    return res.exitCode === 0 && res.stdout.trim() === ackMarker;
  } catch {
    return false;
  }
}

export async function restoreBackupIntoContainer(
  container: EphemeralContainer,
  backupSource: string | fsp.FileHandle,
  format: BackupFormat,
  timeoutMs: number,
): Promise<RestoreBackupResult> {
  const spec = buildRestoreInvocationSpec(format);
  const provenance = {
    tool: spec.tool,
    flags: [...spec.flags],
    exitOnError: spec.exitOnError,
    noOwner: spec.noOwner,
    noPrivileges: spec.noPrivileges,
  };

  const ownsHandle = typeof backupSource === 'string';
  let fh: fsp.FileHandle;
  if (ownsHandle) {
    const preStats = await fsp.stat(backupSource);
    if (!preStats.isFile()) {
      throw new Error(`Path is not a regular file: ${backupSource}`);
    }
    const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);
    fh = await fsp.open(backupSource, openFlags);
    const stats = await fh.stat();
    if (!stats.isFile()) {
      await fh.close();
      throw new Error(`Path is not a regular file: ${backupSource}`);
    }
  } else {
    fh = backupSource;
  }

  try {
    const restoreDeadlineMs = performance.now() + timeoutMs;

    if (format === 'plain' || format === 'plain-gz') {
      const supportsRestrict = await probePsqlRestrictSupport(
        container,
        remainingTimeoutMs(restoreDeadlineMs),
      );
      if (!supportsRestrict) {
        // Fail closed on unpatched PostgreSQL images lacking native psql \restrict
        // protection (CVE-2025-8714). Never spawn psql against untrusted plain SQL
        // without kernel/client-enforced \restrict locking; still hash the already-open
        // handle so the signed failure report records the exact backup SHA-256 and size.
        const digest = await finishHashFromHandle(fh, crypto.createHash('sha256'), 0);
        return {
          success: false,
          exitCode: 1,
          errorSummary: PSQL_RESTRICT_REQUIRED_ERROR_SUMMARY,
          ...provenance,
          diagnostics: [
            {
              code: 'pg_version_mismatch',
              hint: PSQL_RESTRICT_REQUIRED_DIAGNOSTIC_HINT,
            },
          ],
          sha256: digest.sha256,
          sizeBytes: digest.sizeBytes,
        };
      }

      const eofSentinel = `backupcert_eof_${crypto.randomBytes(16).toString('hex')}`;
      const expectedEofLine = formatExpectedEofSentinelLine(eofSentinel);
      // Native psql \restrict locks out all backslash meta-commands inside the untrusted stream,
      // and DISCARD ALL; + EOF sentinel are delivered out-of-band via `-f - -c ...` so the
      // sentinel NEVER enters untrusted stdin. `-f -` flushes any pending trailing SQL statement
      // automatically at EOF without emitting a bare `;` (which would otherwise make psql
      // re-execute a preceding COPY ... FROM stdin; statement). Unterminated COPY/quotes/comments
      // leave \restrict active so the trailing `-c \echo` fails closed, and `-c DISCARD ALL;`
      // fails inside any open transaction.
      const restrictKey = crypto.randomBytes(16).toString('hex');
      const eofPrefix = Buffer.from(`\\restrict ${restrictKey}\n`, 'utf8');
      const eofTrailer = Buffer.from(`\n\\unrestrict ${restrictKey}\n`, 'utf8');
      const dockerArgs: string[] = [
        'exec',
        '-i',
        '-u',
        PG_USER,
        '-e',
        'PGPASSWORD',
        container.containerId,
        spec.tool,
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
        ...spec.flags,
        '-f',
        '-',
        '-c',
        'DISCARD ALL;',
        '-c',
        `\\echo ${eofSentinel} :ON_ERROR_STOP`,
      ];

      const res = await streamHandleToDocker(fh, dockerArgs, {
        env: { PGPASSWORD: container.password },
        gzipped: format === 'plain-gz',
        eofPrefix,
        eofTrailer,
        expectedEofLine,
        plainSqlGuard: { supersedePgDumpRestrict: true },
        failOnStderrPgError: true,
        timeoutMs: remainingTimeoutMs(restoreDeadlineMs),
        timeoutLabel: 'Database restore',
      });
      if (res.exitCode === 0 && (res.sizeBytes === 0 || res.outputBytes === 0)) {
        return {
          success: false,
          exitCode: 1,
          errorSummary:
            format === 'plain-gz'
              ? 'Gzipped SQL backup decompressed to 0 bytes (empty payload)'
              : 'Backup file is empty (0 bytes)',
          ...provenance,
          diagnostics: [],
          sha256: res.sha256,
          sizeBytes: res.sizeBytes,
        };
      }
      const cleanedErr = sanitizeStderr(res.stderr, getContainerSecrets(container), {
        truncated: res.stderrTruncated,
      });
      const failed = res.exitCode !== 0;
      return {
        success: !failed,
        exitCode: res.exitCode,
        errorSummary: failed ? cleanedErr || `psql exited with code ${res.exitCode}` : null,
        ...provenance,
        diagnostics: failed ? classifyRestoreDiagnostics(cleanedErr) : [],
        sha256: res.sha256,
        sizeBytes: res.sizeBytes,
      };
    }

    // Custom (.dump) or Tar (.tar): stream bytes directly from the opened FileHandle into
    // the container while computing SHA-256 on the exact bytes transferred (eliminating TOCTOU),
    // and verify the on-disk byte count inside the container matches copyRes.sizeBytes.
    const containerBackupPath = format === 'custom' ? '/tmp/backupcert.dump' : '/tmp/backupcert.tar';
    const copyRes = await streamHandleToDocker(
      fh,
      [
        'exec',
        '-i',
        '-u',
        PG_USER,
        container.containerId,
        'sh',
        '-c',
        'cat > "$1" && wc -c < "$1"',
        '_',
        containerBackupPath,
      ],
      {
        gzipped: false,
        validateTarFrames: format === 'tar',
        timeoutMs: remainingTimeoutMs(restoreDeadlineMs),
        timeoutLabel: 'Backup transfer into container',
      },
    );
    if (copyRes.exitCode !== 0) {
      const cleanedErr = sanitizeStderr(copyRes.stderr, getContainerSecrets(container), {
        truncated: copyRes.stderrTruncated,
      });
      return {
        success: false,
        exitCode: copyRes.exitCode,
        errorSummary: `Failed to transfer backup into container: ${cleanedErr}`,
        ...provenance,
        diagnostics: [],
        sha256: copyRes.sha256,
        sizeBytes: copyRes.sizeBytes,
      };
    }
    if (copyRes.sizeBytes === 0) {
      return {
        success: false,
        exitCode: 1,
        errorSummary: 'Backup file is empty (0 bytes)',
        ...provenance,
        diagnostics: [],
        sha256: copyRes.sha256,
        sizeBytes: 0,
      };
    }
    const transferredBytesRaw = copyRes.stdout.trim();
    const transferredBytes = /^\d+$/.test(transferredBytesRaw) ? Number(transferredBytesRaw) : NaN;
    if (!Number.isSafeInteger(transferredBytes) || transferredBytes !== copyRes.sizeBytes) {
      const observedDisplay = Number.isSafeInteger(transferredBytes)
        ? `${transferredBytes} bytes`
        : 'unparseable byte count';
      return {
        success: false,
        exitCode: 1,
        errorSummary: `Backup transfer size mismatch inside container (expected ${copyRes.sizeBytes} bytes, observed ${observedDisplay})`,
        ...provenance,
        diagnostics: [],
        sha256: copyRes.sha256,
        sizeBytes: copyRes.sizeBytes,
      };
    }

    const restoreResult = await runProcess(
      'docker',
      [
        'exec',
        '-u',
        PG_USER,
        '-e',
        'PGPASSWORD',
        container.containerId,
        spec.tool,
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
        ...spec.flags,
        containerBackupPath,
      ],
      {
        timeoutMs: remainingTimeoutMs(restoreDeadlineMs),
        env: { PGPASSWORD: container.password },
      },
    );

    const cleanedErr = sanitizeStderr(restoreResult.stderr, getContainerSecrets(container), {
      truncated: restoreResult.stderrTruncated,
    });
    const failed = restoreResult.exitCode !== 0;
    return {
      success: !failed,
      exitCode: restoreResult.exitCode,
      errorSummary: failed
        ? cleanedErr || `pg_restore exited with code ${restoreResult.exitCode}`
        : null,
      ...provenance,
      diagnostics: failed ? classifyRestoreDiagnostics(cleanedErr) : [],
      sha256: copyRes.sha256,
      sizeBytes: copyRes.sizeBytes,
    };
  } finally {
    if (ownsHandle) {
      await fh.close();
    }
  }
}

/**
 * Builds hardened `docker exec ... psql` arguments for executing read-only SQL via `-c`
 * (never stdin). Because the first `-c` begins with `BEGIN TRANSACTION READ ONLY;`,
 * `psql` sends the string directly to PostgreSQL without parsing backslash meta-commands
 * (`\!`, `\i`, `\copy`), while keeping trailing `--` single-line comments valid.
 * Passes `PGPASSWORD` by name only so secrets are inherited via process env, never argv.
 */
export function buildReadOnlyPsqlArgs(params: {
  containerId: string;
  user: string;
  password?: string;
  sql: string;
  statementTimeoutMs: number;
  searchPath?: string;
  disableEventTriggers?: boolean;
}): string[] {
  if (params.disableEventTriggers && params.user !== PG_USER) {
    throw new Error('disableEventTriggers is only permitted for superuser inspection queries');
  }
  const effectiveStmtTimeout = Math.min(
    MAX_SET_TIMEOUT_MS,
    Math.max(1000, Math.round(params.statementTimeoutMs)),
  );
  const pgOptionParts = [
    '-c default_transaction_read_only=on',
    `-c statement_timeout=${effectiveStmtTimeout}`,
  ];
  if (params.user === PG_USER) {
    pgOptionParts.push('-c role=none');
  }
  if (params.searchPath) {
    pgOptionParts.push(`-c search_path=${params.searchPath}`);
  }
  if (params.disableEventTriggers) {
    pgOptionParts.push('-c event_triggers=off');
  }
  const pgOptions = pgOptionParts.join(' ');
  const trimmedSql = params.sql.trim();
  validateReadOnlyAssertionSql(trimmedSql);
  const queryCommand = `BEGIN TRANSACTION READ ONLY;\n${trimmedSql}`;

  return [
    'exec',
    '-u',
    PG_USER,
    '-e',
    'PGPASSWORD',
    '-e',
    `PGOPTIONS=${pgOptions}`,
    params.containerId,
    'psql',
    '-h',
    '127.0.0.1',
    '-U',
    params.user,
    '-d',
    PG_DB,
    '-X',
    '-q',
    '-t',
    '-A',
    '-F',
    '\t',
    '-v',
    'ON_ERROR_STOP=1',
    '-c',
    queryCommand,
    '-c',
    'ROLLBACK',
  ];
}

async function runReadOnlyPsql(
  container: EphemeralContainer,
  sql: string,
  timeoutMs: number,
  options?: {
    statementTimeoutMs?: number;
    useReadOnlyRole?: boolean;
    searchPath?: string;
  },
): Promise<ExecResult> {
  const statementTimeoutMs = Math.min(options?.statementTimeoutMs ?? 30000, timeoutMs);
  const useRo = options?.useReadOnlyRole === true;
  if (useRo && (!container.roUser || !container.roPassword)) {
    throw new Error('Read-only assertion role has not been initialized');
  }

  const password = useRo ? (container.roPassword as string) : container.password;
  const tryWithEventTriggersOff = !useRo && container.supportsEventTriggersGuc !== false;
  const args = buildReadOnlyPsqlArgs({
    containerId: container.containerId,
    user: useRo ? (container.roUser as string) : PG_USER,
    sql,
    statementTimeoutMs,
    searchPath: options?.searchPath,
    disableEventTriggers: tryWithEventTriggersOff,
  });

  const res = await runProcess('docker', args, {
    timeoutMs,
    env: { PGPASSWORD: password },
  });
  if (
    tryWithEventTriggersOff &&
    res.exitCode !== 0 &&
    UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE.test(res.stderr)
  ) {
    container.supportsEventTriggersGuc = false;
    const fallbackArgs = buildReadOnlyPsqlArgs({
      containerId: container.containerId,
      user: PG_USER,
      sql,
      statementTimeoutMs,
      searchPath: options?.searchPath,
      disableEventTriggers: false,
    });
    return runProcess('docker', fallbackArgs, {
      timeoutMs,
      env: { PGPASSWORD: password },
    });
  }
  if (tryWithEventTriggersOff && res.exitCode === 0) {
    container.supportsEventTriggersGuc = true;
  }
  return res;
}

/**
 * Builds hardened `docker exec -i ... psql ... -f -` arguments for superuser setup commands
 * executed against the restored database (disabling event triggers and provisioning the
 * least-privilege read-only assertion role). Enforces `-c role=none`, `-c search_path=pg_catalog`,
 * `-c default_transaction_read_only=off`, `-c statement_timeout=<budget>`, and optional
 * `-c event_triggers=off` so malicious `ALTER DATABASE/ROLE SET role` or
 * `default_transaction_read_only` settings in a restored backup cannot downgrade or DoS
 * superuser setup, while streaming setup SQL (containing the ephemeral role password) over
 * stdin via `-f -` so secrets never appear in host process `argv`.
 */
export function buildSuperuserSetupPsqlArgs(params: {
  containerId: string;
  statementTimeoutMs: number;
  disableEventTriggers: boolean;
}): string[] {
  const effectiveStmtTimeout = Math.min(
    MAX_SET_TIMEOUT_MS,
    Math.max(1000, Math.round(params.statementTimeoutMs)),
  );
  const pgOptionParts = [
    '-c role=none',
    '-c search_path=pg_catalog',
    '-c default_transaction_read_only=off',
    `-c statement_timeout=${effectiveStmtTimeout}`,
  ];
  if (params.disableEventTriggers) {
    pgOptionParts.push('-c event_triggers=off');
  }
  return [
    'exec',
    '-i',
    '-u',
    PG_USER,
    '-e',
    'PGPASSWORD',
    '-e',
    `PGOPTIONS=${pgOptionParts.join(' ')}`,
    params.containerId,
    'psql',
    '-h',
    '127.0.0.1',
    '-U',
    PG_USER,
    '-d',
    PG_DB,
    '-X',
    '-q',
    '-v',
    'ON_ERROR_STOP=1',
    '-f',
    '-',
  ];
}

/**
 * Builds the stdin payload for superuser setup `psql -f -` invocations, prepending explicit
 * `RESET ROLE`, read-write session state, and `pg_catalog` search_path before `sqlCommand`.
 */
export function buildSuperuserSetupPsqlStdin(sqlCommand: string): string {
  return [
    'RESET ROLE;',
    'SET default_transaction_read_only = off;',
    'SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE;',
    'SET search_path = pg_catalog;',
    'RESET ROLE;',
    sqlCommand,
  ].join('\n');
}

/**
 * Builds the superuser SQL script that provisions a least-privilege, zero-membership
 * non-superuser read-only assertion role (`NOINHERIT`, no `pg_read_all_data` or other
 * role grants) with explicit `USAGE`/`SELECT` on all non-system schemas, relations,
 * and sequences, and revokes write/create/temp/large-object/set_config, non-default-PUBLIC
 * `pg_catalog` server-file/admin routines, non-bootstrap `pg_catalog` routines,
 * `SECURITY DEFINER` routines, user-schema routines, and third-party `WITH GRANT OPTION`
 * grants to `PUBLIC` across `datacl`, `nspacl`, `relacl`, `attacl`, and `proacl` (handling
 * cross-schema parameter/return/element type `USAGE` grants cleanly on both success and
 * error paths).
 */
export function buildReadOnlyRoleSetupSql(roUser: string, roPassword: string): string {
  return `
DO $bc_ro$
DECLARE
  s RECORD;
  c RECORD;
  p RECORD;
  g RECORD;
  dep_nsp RECORD;
  had_usage BOOLEAN;
  granted_schemas TEXT[];
  tmp_nsp TEXT;
BEGIN
  RESET ROLE;
  SET LOCAL search_path = pg_catalog;

  EXECUTE pg_catalog.format(
    'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L',
    '${roUser}',
    '${roPassword}'
  );

  EXECUTE pg_catalog.format('ALTER ROLE %I SET default_transaction_read_only = on', '${roUser}');
  EXECUTE pg_catalog.format(
    'ALTER ROLE %I IN DATABASE %I SET default_transaction_read_only = on',
    '${roUser}',
    pg_catalog.current_database()
  );
  EXECUTE pg_catalog.format('ALTER ROLE %I SET standard_conforming_strings = on', '${roUser}');
  EXECUTE pg_catalog.format(
    'ALTER ROLE %I IN DATABASE %I SET standard_conforming_strings = on',
    '${roUser}',
    pg_catalog.current_database()
  );
  EXECUTE pg_catalog.format('ALTER ROLE %I SET role = none', '${roUser}');
  EXECUTE pg_catalog.format(
    'ALTER ROLE %I IN DATABASE %I SET role = none',
    '${roUser}',
    pg_catalog.current_database()
  );

  -- Revoke CREATE/TEMP on current database from PUBLIC directly and via every
  -- third-party grantor recorded in pg_database.datacl, revoking only the exact
  -- whitelisted privileges granted by each grantor.
  EXECUTE pg_catalog.format('REVOKE CREATE, TEMP ON DATABASE %I FROM PUBLIC CASCADE', pg_catalog.current_database());
  FOR g IN
    SELECT
      r.oid AS role_oid,
      r.rolname,
      pg_catalog.string_agg(
        DISTINCT CASE WHEN a.privilege_type = 'TEMP' THEN 'TEMPORARY' ELSE a.privilege_type END,
        ', '
        ORDER BY CASE WHEN a.privilege_type = 'TEMP' THEN 'TEMPORARY' ELSE a.privilege_type END
      ) AS privs
    FROM pg_catalog.pg_database d
    CROSS JOIN LATERAL pg_catalog.aclexplode(d.datacl) a
    JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
    WHERE d.datname = pg_catalog.current_database()
      AND d.datacl IS NOT NULL
      AND a.grantee = 0
      AND a.privilege_type IN ('CREATE', 'TEMPORARY', 'TEMP')
    GROUP BY r.oid, r.rolname
  LOOP
    BEGIN
      EXECUTE pg_catalog.format('SET LOCAL ROLE %I', g.rolname);
      EXECUTE pg_catalog.format('REVOKE %s ON DATABASE %I FROM PUBLIC CASCADE', g.privs, pg_catalog.current_database());
      EXECUTE 'RESET ROLE';
    EXCEPTION WHEN OTHERS THEN
      EXECUTE 'RESET ROLE';
      RAISE;
    END;
  END LOOP;

  EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO %I', pg_catalog.current_database(), '${roUser}');

  -- Grant explicit USAGE/SELECT on all non-system schemas, relations (ordinary/partitioned
  -- tables, views, materialized views, foreign tables), and sequences without granting
  -- pg_read_all_data or any other role membership (blocks SET ROLE privilege escalation).
  FOR s IN
    SELECT oid AS nsp_oid, nspname
    FROM pg_catalog.pg_namespace
    WHERE nspname NOT IN ('pg_catalog', 'information_schema')
      AND nspname NOT LIKE 'pg_toast%'
      AND nspname NOT LIKE 'pg_temp_%'
  LOOP
    -- Revoke schema CREATE from PUBLIC directly and via every third-party grantor in nspacl.
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM PUBLIC CASCADE', s.nspname);
    FOR g IN
      SELECT DISTINCT r.oid AS role_oid, r.rolname
      FROM pg_catalog.pg_namespace n2
      CROSS JOIN LATERAL pg_catalog.aclexplode(n2.nspacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE n2.oid = s.nsp_oid
        AND n2.nspacl IS NOT NULL
        AND a.grantee = 0
        AND a.privilege_type = 'CREATE'
    LOOP
      BEGIN
        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', g.rolname);
        EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM PUBLIC CASCADE', s.nspname);
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        RAISE;
      END;
    END LOOP;

    EXECUTE pg_catalog.format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA %I FROM PUBLIC CASCADE', s.nspname);
    EXECUTE pg_catalog.format('REVOKE USAGE, UPDATE ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC CASCADE', s.nspname);

    -- Loop 1 (pg_class.relacl): Revoke any surviving third-party WITH GRANT OPTION
    -- relation-level grants to PUBLIC, revoking ONLY the exact whitelisted privileges
    -- actually granted by each grantor so non-column privileges (e.g. sequence USAGE,
    -- table DELETE/TRUNCATE/TRIGGER) never push down to system column "tableoid".
    FOR c IN
      SELECT
        cl.oid AS rel_oid,
        cl.relname,
        cl.relkind,
        r.oid AS role_oid,
        r.rolname,
        pg_catalog.string_agg(DISTINCT a.privilege_type, ', ' ORDER BY a.privilege_type) AS privs
      FROM pg_catalog.pg_class cl
      CROSS JOIN LATERAL pg_catalog.aclexplode(cl.relacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE cl.relnamespace = s.nsp_oid
        AND cl.relacl IS NOT NULL
        AND a.grantee = 0
        AND (
          (cl.relkind = 'S' AND a.privilege_type IN ('USAGE', 'UPDATE'))
          OR (
            cl.relkind IN ('r', 'p', 'v', 'm', 'f')
            AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
          )
        )
      GROUP BY cl.oid, cl.relname, cl.relkind, r.oid, r.rolname
    LOOP
      had_usage := pg_catalog.has_schema_privilege(c.role_oid, s.nsp_oid, 'USAGE');
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, c.rolname);
      END IF;
      BEGIN
        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', c.rolname);
        IF c.relkind = 'S' THEN
          EXECUTE pg_catalog.format('REVOKE %s ON SEQUENCE %I.%I FROM PUBLIC CASCADE', c.privs, s.nspname, c.relname);
        ELSE
          EXECUTE pg_catalog.format('REVOKE %s ON TABLE %I.%I FROM PUBLIC CASCADE', c.privs, s.nspname, c.relname);
        END IF;
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        IF NOT had_usage THEN
          EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
        END IF;
        RAISE;
      END;
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
      END IF;
    END LOOP;

    -- Loop 2 (pg_attribute.attacl): Revoke any surviving third-party column-level
    -- WITH GRANT OPTION grants to PUBLIC (INSERT/UPDATE/REFERENCES on non-sequence
    -- relations) at column granularity so grantors lacking table-level privileges
    -- never trigger "permission denied for table ...".
    FOR c IN
      SELECT
        cl.oid AS rel_oid,
        cl.relname,
        r.oid AS role_oid,
        r.rolname,
        a.privilege_type,
        pg_catalog.string_agg(
          DISTINCT pg_catalog.quote_ident(att.attname),
          ', '
          ORDER BY pg_catalog.quote_ident(att.attname)
        ) AS cols
      FROM pg_catalog.pg_class cl
      JOIN pg_catalog.pg_attribute att ON att.attrelid = cl.oid
      CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE cl.relnamespace = s.nsp_oid
        AND cl.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND att.attnum > 0
        AND NOT att.attisdropped
        AND att.attacl IS NOT NULL
        AND a.grantee = 0
        AND a.privilege_type IN ('INSERT', 'UPDATE', 'REFERENCES')
      GROUP BY cl.oid, cl.relname, r.oid, r.rolname, a.privilege_type
    LOOP
      had_usage := pg_catalog.has_schema_privilege(c.role_oid, s.nsp_oid, 'USAGE');
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, c.rolname);
      END IF;
      BEGIN
        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', c.rolname);
        EXECUTE pg_catalog.format('REVOKE %s (%s) ON TABLE %I.%I FROM PUBLIC CASCADE', c.privilege_type, c.cols, s.nspname, c.relname);
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        IF NOT had_usage THEN
          EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
        END IF;
        RAISE;
      END;
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
      END IF;
    END LOOP;

    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, '${roUser}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s.nspname, '${roUser}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', s.nspname, '${roUser}');
  END LOOP;

  -- Revoke EXECUTE from PUBLIC on:
  --  1. Explicit high-risk pg_catalog denylist (large-object write/IO functions & set_config);
  --  2. Any pg_catalog routine in pg_init_privs (privtype = 'i') that does NOT grant EXECUTE
  --     to PUBLIC by default yet currently has PUBLIC EXECUTE (or NULL proacl), covering all
  --     server-file/admin/state-mutating functions (pg_read_file, pg_ls_dir, pg_stat_reset,
  --     pg_reload_conf, etc.) while preserving default-PUBLIC built-ins (length, now, count);
  --  3. Any non-bootstrap routine placed in pg_catalog (oid >= 16384) granting EXECUTE to PUBLIC;
  --  4. All SECURITY DEFINER routines;
  --  5. All functions/procedures/window functions/aggregates in non-system schemas.
  -- Also revoke any surviving third-party WITH GRANT OPTION grants to PUBLIC by acting
  -- as each distinct grantor recorded in pg_proc.proacl, temporarily granting USAGE on the
  -- routine's own schema and all non-system parameter/return/element type schemas, and
  -- unconditionally revoking all temporary USAGE grants on both success and error paths.
  FOR p IN
    SELECT
      pr.oid AS proc_oid,
      n.oid AS nsp_oid,
      n.nspname,
      pr.oid::pg_catalog.regprocedure::text AS sig,
      (
        pr.proargtypes::pg_catalog.oid[]
        || COALESCE(pr.proallargtypes, ARRAY[]::pg_catalog.oid[])
        || ARRAY[pr.prorettype]
      ) AS dep_type_oids
    FROM pg_catalog.pg_proc pr
    JOIN pg_catalog.pg_namespace n ON n.oid = pr.pronamespace
    WHERE pr.prokind IN ('f', 'p', 'w', 'a')
      AND (
        (
          n.nspname = 'pg_catalog'
          AND (
            pr.proname IN (
              'lo_create',
              'lo_creat',
              'lo_from_bytea',
              'lo_open',
              'lo_put',
              'lo_truncate',
              'lo_truncate64',
              'lo_unlink',
              'lowrite',
              'lo_import',
              'lo_export',
              'set_config'
            )
            OR (
              (
                pr.proacl IS NULL
                OR EXISTS (
                  SELECT 1
                  FROM pg_catalog.aclexplode(pr.proacl) a
                  WHERE a.grantee = 0
                    AND a.privilege_type = 'EXECUTE'
                )
              )
              AND (
                pr.oid >= 16384
                OR EXISTS (
                  SELECT 1
                  FROM pg_catalog.pg_init_privs ip
                  WHERE ip.classoid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                    AND ip.objoid = pr.oid
                    AND ip.objsubid = 0
                    AND ip.privtype = 'i'
                    AND NOT EXISTS (
                      SELECT 1
                      FROM pg_catalog.aclexplode(ip.initprivs) ia
                      WHERE ia.grantee = 0
                        AND ia.privilege_type = 'EXECUTE'
                    )
                )
              )
            )
          )
        )
        OR pr.prosecdef = true
        OR (
          n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
        )
      )
  LOOP
    EXECUTE 'REVOKE EXECUTE ON ROUTINE ' || p.sig || ' FROM PUBLIC CASCADE';

    FOR g IN
      SELECT DISTINCT r.oid AS role_oid, r.rolname
      FROM pg_catalog.pg_proc pr2
      CROSS JOIN LATERAL pg_catalog.aclexplode(pr2.proacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE pr2.oid = p.proc_oid
        AND pr2.proacl IS NOT NULL
        AND a.grantee = 0
        AND a.privilege_type = 'EXECUTE'
    LOOP
      granted_schemas := ARRAY[]::text[];
      BEGIN
        FOR dep_nsp IN
          SELECT DISTINCT n2.oid AS nsp_oid, n2.nspname
          FROM (
            SELECT p.nsp_oid AS nsp_oid
            UNION
            SELECT t.typnamespace
            FROM pg_catalog.pg_type t
            WHERE t.oid = ANY(p.dep_type_oids)
            UNION
            SELECT t2.typnamespace
            FROM pg_catalog.pg_type t
            JOIN pg_catalog.pg_type t2 ON t2.oid IN (t.typelem, t.typbasetype)
            WHERE t.oid = ANY(p.dep_type_oids)
              AND t2.oid <> 0
          ) deps
          JOIN pg_catalog.pg_namespace n2 ON n2.oid = deps.nsp_oid
          WHERE n2.nspname <> 'pg_catalog'
            AND n2.nspname NOT LIKE 'pg_toast%'
            AND n2.nspname NOT LIKE 'pg_temp_%'
        LOOP
          IF NOT pg_catalog.has_schema_privilege(g.role_oid, dep_nsp.nsp_oid, 'USAGE') THEN
            EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', dep_nsp.nspname, g.rolname);
            granted_schemas := pg_catalog.array_append(granted_schemas, dep_nsp.nspname);
          END IF;
        END LOOP;

        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', g.rolname);
        EXECUTE 'REVOKE EXECUTE ON ROUTINE ' || p.sig || ' FROM PUBLIC CASCADE';
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        FOREACH tmp_nsp IN ARRAY granted_schemas LOOP
          EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', tmp_nsp, g.rolname);
        END LOOP;
        RAISE;
      END;
      FOREACH tmp_nsp IN ARRAY granted_schemas LOOP
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', tmp_nsp, g.rolname);
      END LOOP;
    END LOOP;
  END LOOP;
END
$bc_ro$;
`;
}

/**
 * Provisions a least-privilege non-superuser read-only role inside the ephemeral container
 * for executing user-supplied `--assert-sql` queries. First disables any restored event
 * triggers in a separate invocation before the role password is ever passed to PostgreSQL,
 * ensures read-write setup succeeds even on read-only replica dumps
 * (`ALTER DATABASE ... SET default_transaction_read_only = on`) or role-downgraded dumps
 * (`ALTER DATABASE/ROLE ... SET role = '<lowpriv>'`), and revokes write/create/temp/
 * large-object/set_config/non-default-PUBLIC pg_catalog/SECURITY DEFINER/user-function
 * privileges from PUBLIC (including third-party WITH GRANT OPTION grantors).
 */
export async function setupReadOnlyAssertionRole(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<void> {
  const setupDeadlineMs = performance.now() + timeoutMs;

  // Step 1: Disable all restored event triggers in a separate superuser invocation
  // BEFORE roPassword is ever generated or passed to PostgreSQL, preventing any
  // backup-supplied ddl_command_end/ddl_command_start trigger from stealing credentials
  // via current_query() or escalating the read-only role to SUPERUSER.
  const disableEventTriggersSql = `
DO $bc_evt$
DECLARE
  et RECORD;
BEGIN
  FOR et IN
    SELECT evtname
    FROM pg_catalog.pg_event_trigger
  LOOP
    EXECUTE pg_catalog.format('ALTER EVENT TRIGGER %I DISABLE', et.evtname);
  END LOOP;
END
$bc_evt$;
`;

  const runSuperuserSetupPsql = async (sqlCommand: string): Promise<ExecResult> => {
    const fullStdin = buildSuperuserSetupPsqlStdin(sqlCommand);
    const buildArgs = (disableEventTriggers: boolean, budgetMs: number): string[] =>
      buildSuperuserSetupPsqlArgs({
        containerId: container.containerId,
        statementTimeoutMs: budgetMs,
        disableEventTriggers,
      });

    const tryWithEventTriggersOff = container.supportsEventTriggersGuc !== false;
    const budget1 = remainingTimeoutMs(setupDeadlineMs);
    const res = await runProcess('docker', buildArgs(tryWithEventTriggersOff, budget1), {
      timeoutMs: budget1,
      env: { PGPASSWORD: container.password },
      stdinText: fullStdin,
    });
    if (
      tryWithEventTriggersOff &&
      res.exitCode !== 0 &&
      UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE.test(res.stderr)
    ) {
      container.supportsEventTriggersGuc = false;
      const budget2 = remainingTimeoutMs(setupDeadlineMs);
      return runProcess('docker', buildArgs(false, budget2), {
        timeoutMs: budget2,
        env: { PGPASSWORD: container.password },
        stdinText: fullStdin,
      });
    }
    if (tryWithEventTriggersOff && res.exitCode === 0) {
      container.supportsEventTriggersGuc = true;
    }
    return res;
  };

  const disableTriggersRes = await runSuperuserSetupPsql(disableEventTriggersSql);

  if (disableTriggersRes.exitCode !== 0) {
    const cleaned = sanitizeStderr(disableTriggersRes.stderr, [container.password], {
      truncated: disableTriggersRes.stderrTruncated,
    });
    throw new Error(`Failed to disable restored event triggers prior to role setup: ${cleaned}`);
  }

  const roUser = `backupcert_ro_${crypto.randomBytes(4).toString('hex')}`;
  const roPassword = crypto.randomBytes(24).toString('hex');
  const setupSql = buildReadOnlyRoleSetupSql(roUser, roPassword);

  const res = await runSuperuserSetupPsql(setupSql);

  if (res.exitCode !== 0) {
    const cleaned = sanitizeStderr(res.stderr, [container.password, roPassword], {
      truncated: res.stderrTruncated,
    });
    throw new Error(`Failed to provision least-privilege read-only role: ${cleaned}`);
  }

  container.roUser = roUser;
  container.roPassword = roPassword;
}

export async function queryPostgresVersion(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<string | null> {
  const res = await runReadOnlyPsql(container, 'SELECT pg_catalog.version()', timeoutMs, {
    statementTimeoutMs: 10000,
    searchPath: 'pg_catalog',
  });
  if (res.exitCode !== 0) {
    return null;
  }
  const line = res.stdout.trim().split(/\r?\n/)[0]?.trim();
  return line || null;
}

export const INVENTORY_WITH_XPATH_SQL = `
SELECT COALESCE(pg_catalog.json_agg(t ORDER BY t.schema_name, t.table_name), '[]'::pg_catalog.json)
FROM (
  SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    (
      SELECT pg_catalog.count(*)::bigint
      FROM pg_catalog.pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    ) AS column_count,
    (pg_catalog.xpath('/row/cnt/text()', pg_catalog.query_to_xml(pg_catalog.format('SELECT pg_catalog.count(*) AS cnt FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text::bigint AS row_count
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND n.nspname NOT LIKE 'pg_temp_%'
) t
`;

export const INVENTORY_METADATA_ONLY_SQL = `
SELECT COALESCE(pg_catalog.json_agg(t ORDER BY t.schema_name, t.table_name), '[]'::pg_catalog.json)
FROM (
  SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    (
      SELECT pg_catalog.count(*)::bigint
      FROM pg_catalog.pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    ) AS column_count
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND n.nspname NOT LIKE 'pg_temp_%'
) t
`;

export const EXTENSIONS_INVENTORY_SQL = `
SELECT COALESCE(pg_catalog.json_agg(e ORDER BY e.ext_name), '[]'::pg_catalog.json)
FROM (
  SELECT
    ext.extname AS ext_name,
    ext.extversion AS ext_version,
    n.nspname AS ext_schema
  FROM pg_catalog.pg_extension ext
  LEFT JOIN pg_catalog.pg_namespace n ON n.oid = ext.extnamespace
) e
`;

export const MAX_EXTENSIONS_INVENTORY = 256;

/**
 * Parses and sanitizes structural PostgreSQL extension inventory metadata returned
 * by EXTENSIONS_INVENTORY_SQL. Strips ANSI/control/bidi characters, bounds entry
 * count and scalar lengths, and sorts deterministically by extension name.
 */
export function parseRestoredExtensionsJson(stdout: string): ExtensionInventoryEntry[] {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return [];
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    return [];
  }

  const compareExtensions = (a: ExtensionInventoryEntry, b: ExtensionInventoryEntry): number => {
    if (a.name !== b.name) {
      return a.name < b.name ? -1 : 1;
    }
    if (a.version !== b.version) {
      return a.version < b.version ? -1 : 1;
    }
    const sa = a.schema ?? '';
    const sb = b.schema ?? '';
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  };

  const entries: ExtensionInventoryEntry[] = [];
  const compactionThreshold = MAX_EXTENSIONS_INVENTORY * 4;
  for (const item of parsed) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.ext_name !== 'string') {
      continue;
    }
    const name = sanitizeScalarValue(rec.ext_name);
    if (!name) {
      continue;
    }
    const version =
      typeof rec.ext_version === 'string' ? sanitizeScalarValue(rec.ext_version) : '';
    const schemaRaw =
      typeof rec.ext_schema === 'string' ? sanitizeScalarValue(rec.ext_schema) : '';
    entries.push({
      name,
      version,
      schema: schemaRaw || null,
    });
    if (entries.length >= compactionThreshold) {
      entries.sort(compareExtensions);
      entries.length = MAX_EXTENSIONS_INVENTORY;
    }
  }

  entries.sort(compareExtensions);
  if (entries.length > MAX_EXTENSIONS_INVENTORY) {
    entries.length = MAX_EXTENSIONS_INVENTORY;
  }

  return entries;
}

export async function inspectRestoredExtensions(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<ExtensionInventoryEntry[]> {
  const res = await runReadOnlyPsql(container, EXTENSIONS_INVENTORY_SQL, timeoutMs, {
    statementTimeoutMs: Math.min(10000, timeoutMs),
    searchPath: 'pg_catalog',
  });
  if (res.exitCode !== 0) {
    const cleaned = sanitizeStderr(res.stderr, getContainerSecrets(container), {
      truncated: res.stderrTruncated,
    });
    throw new Error(`Failed to inspect restored PostgreSQL extensions: ${cleaned}`);
  }
  return parseRestoredExtensionsJson(res.stdout);
}

export function quotePgIdentifier(ident: string): string {
  if (ident.includes('\0')) {
    throw new Error('PostgreSQL identifier cannot contain NUL byte');
  }
  return `"${ident.replace(/"/g, '""')}"`;
}

function parseNonNegativeSafeInt(value: unknown, fieldName: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(
      `Invalid ${fieldName} in restored inventory JSON: expected a non-negative safe integer`,
    );
  }
  return value;
}

function parseNonNegativeSafeIntString(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName} in restored inventory output: expected a non-negative safe integer`,
    );
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(
      `Invalid ${fieldName} in restored inventory output: value exceeds MAX_SAFE_INTEGER`,
    );
  }
  return parsed;
}

export interface RestoredTableInventoryEntry extends TableInventoryEntry {
  rawSchema: string;
  rawTable: string;
}

/**
 * Parses and sanitizes restored table inventory JSON returned by INVENTORY_WITH_XPATH_SQL.
 * Validates array/object structure and non-negative safe integer counts, preserves exact
 * raw PostgreSQL identifiers (`rawSchema`/`rawTable`) for assertion matching and distinct
 * schema counting, and strips ANSI escape sequences, C0/C1 control characters, Unicode BiDi
 * controls, and lone UTF-16 surrogates from display fields (`schema`/`table`).
 */
export function parseRestoredInventoryJson(stdout: string): RestoredTableInventoryEntry[] {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return [];
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid restored inventory JSON: expected an array');
  }

  const entries: RestoredTableInventoryEntry[] = [];
  for (const item of parsed) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new Error('Invalid restored inventory JSON: expected object entries');
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.schema_name !== 'string' || typeof rec.table_name !== 'string') {
      throw new Error(
        'Invalid restored inventory JSON: each entry must have string schema_name and table_name',
      );
    }
    entries.push({
      rawSchema: rec.schema_name,
      rawTable: rec.table_name,
      schema: stripUnsafeControlAndBidi(rec.schema_name),
      table: stripUnsafeControlAndBidi(rec.table_name),
      columnCount: parseNonNegativeSafeInt(rec.column_count, 'column_count'),
      rowCount: parseNonNegativeSafeInt(rec.row_count, 'row_count'),
    });
  }
  return entries;
}

function parseRestoredInventoryMetadataJson(stdout: string): Array<{
  rawSchema: string;
  rawTable: string;
  schema: string;
  table: string;
  columnCount: number;
}> {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return [];
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid restored inventory metadata JSON: expected an array');
  }

  const entries: Array<{
    rawSchema: string;
    rawTable: string;
    schema: string;
    table: string;
    columnCount: number;
  }> = [];
  for (const item of parsed) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new Error('Invalid restored inventory metadata JSON: expected object entries');
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.schema_name !== 'string' || typeof rec.table_name !== 'string') {
      throw new Error(
        'Invalid restored inventory metadata JSON: each entry must have string schema_name and table_name',
      );
    }
    entries.push({
      rawSchema: rec.schema_name,
      rawTable: rec.table_name,
      schema: stripUnsafeControlAndBidi(rec.schema_name),
      table: stripUnsafeControlAndBidi(rec.table_name),
      columnCount: parseNonNegativeSafeInt(rec.column_count, 'column_count'),
    });
  }
  return entries;
}

export async function inspectRestoredInventory(
  container: EphemeralContainer,
  deadlineMs: number,
): Promise<RestoredTableInventoryEntry[]> {
  const fastTimeout = remainingTimeoutMs(deadlineMs);
  const fastRes = await runReadOnlyPsql(container, INVENTORY_WITH_XPATH_SQL, fastTimeout, {
    statementTimeoutMs: fastTimeout,
    searchPath: 'pg_catalog',
  });
  if (fastRes.exitCode === 0) {
    return parseRestoredInventoryJson(fastRes.stdout);
  }

  // Fallback for custom Postgres builds compiled without libxml; uses -c (never stdin)
  // and safe PostgreSQL double-quoted identifiers so weird table names cannot inject commands.
  const metaTimeout = remainingTimeoutMs(deadlineMs);
  const metaRes = await runReadOnlyPsql(container, INVENTORY_METADATA_ONLY_SQL, metaTimeout, {
    statementTimeoutMs: Math.min(30000, metaTimeout),
    searchPath: 'pg_catalog',
  });
  if (metaRes.exitCode !== 0) {
    const cleaned = sanitizeStderr(metaRes.stderr, getContainerSecrets(container), {
      truncated: metaRes.stderrTruncated,
    });
    throw new Error(`Failed to inspect restored database schema: ${cleaned}`);
  }

  const tables = parseRestoredInventoryMetadataJson(metaRes.stdout);

  const entries: RestoredTableInventoryEntry[] = [];
  for (const t of tables) {
    const countTimeout = remainingTimeoutMs(deadlineMs);
    const countSql = `SELECT pg_catalog.count(*)::bigint FROM ${quotePgIdentifier(t.rawSchema)}.${quotePgIdentifier(t.rawTable)}`;
    const countRes = await runReadOnlyPsql(container, countSql, countTimeout, {
      statementTimeoutMs: Math.min(30000, countTimeout),
      searchPath: 'pg_catalog',
    });
    if (countRes.exitCode !== 0) {
      const cleaned = sanitizeStderr(countRes.stderr, getContainerSecrets(container), {
        truncated: countRes.stderrTruncated,
      });
      throw new Error(`Failed to count rows in ${t.schema}.${t.table}: ${cleaned}`);
    }
    entries.push({
      rawSchema: t.rawSchema,
      rawTable: t.rawTable,
      schema: t.schema,
      table: t.table,
      columnCount: t.columnCount,
      rowCount: parseNonNegativeSafeIntString(countRes.stdout, 'row_count'),
    });
  }

  return entries;
}

export async function runReadOnlySqlAssertion(
  container: EphemeralContainer,
  spec: SqlAssertionSpec,
  timeoutMs: number,
): Promise<AssertionResult> {
  try {
    validateReadOnlyAssertionSql(spec.sql);
    const res = await runReadOnlyPsql(container, spec.sql, timeoutMs, {
      statementTimeoutMs: Math.min(30000, timeoutMs),
      useReadOnlyRole: true,
    });
    if (res.exitCode !== 0) {
      const cleanedErr = sanitizeStderr(res.stderr, getContainerSecrets(container), {
        truncated: res.stderrTruncated,
      });
      return {
        type: 'sql',
        name: spec.name,
        passed: false,
        expected: 'truthy or non-zero first column',
        actual: null,
        detail: `SQL assertion error: ${cleanedErr || `psql exited with code ${res.exitCode}`}`,
      };
    }
    return evaluateSqlStdout(spec, res.stdout);
  } catch (err) {
    return {
      type: 'sql',
      name: spec.name,
      passed: false,
      expected: 'truthy or non-zero first column',
      actual: null,
      detail: `SQL assertion failed: ${(err as Error).message}`,
    };
  }
}

export async function destroyContainer(containerRef: string): Promise<boolean> {
  try {
    await runProcess('docker', ['rm', '-f', containerRef], { timeoutMs: 30000 });
  } catch {
    // Ignore errors from rm -f if container was already removed by --rm or never created
  }

  // Verify destruction via docker inspect
  try {
    const inspect = await runProcess('docker', ['inspect', containerRef], { timeoutMs: 10000 });
    return inspect.exitCode !== 0;
  } catch {
    return false;
  }
}

export function destroyContainerSync(containerRef: string): void {
  try {
    execFileSync('docker', ['rm', '-f', containerRef], {
      stdio: 'ignore',
      timeout: 15000,
      env: buildSanitizedDockerEnv(),
    });
  } catch {
    // Best-effort cleanup on signal termination
  }
}
