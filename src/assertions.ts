import { stripUnsafeControlAndBidi } from './sanitize.js';
import {
  AssertionResult,
  RowAssertionSpec,
  RowOperator,
  SqlAssertionSpec,
  TableInventoryEntry,
} from './types.js';

export { stripUnsafeControlAndBidi };

const IDENTIFIER_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_$]*$/;
const ROW_ASSERTION_REGEX =
  /^([a-zA-Z_][a-zA-Z0-9_$]*\.)?([a-zA-Z_][a-zA-Z0-9_$]*)\s*(>=|<=|==|>|<)\s*(\d+)$/;
const SQL_ASSERTION_NAME_REGEX = /^[a-zA-Z0-9_.-]{1,64}$/;
const MAX_PG_IDENTIFIER_BYTES = 63;

export class AssertionValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AssertionValidationError';
  }
}

export function isValidPgIdentifier(identifier: string): boolean {
  if (!IDENTIFIER_PATTERN.test(identifier)) {
    return false;
  }
  return Buffer.byteLength(identifier, 'utf8') <= MAX_PG_IDENTIFIER_BYTES;
}

export function parseRowAssertion(raw: string): RowAssertionSpec {
  const trimmed = raw.trim();
  const match = ROW_ASSERTION_REGEX.exec(trimmed);
  if (!match) {
    throw new AssertionValidationError(
      `Invalid --assert-rows specification "${raw}". Expected syntax: [schema.]table(>=|==|>|<=|<)count (e.g. users>=100 or public.orders==50)`,
    );
  }

  const rawSchema = match[1] ? match[1].slice(0, -1) : 'public';
  const rawTable = match[2] ?? '';
  const operator = match[3] as RowOperator;
  const countStr = match[4] ?? '';

  if (!isValidPgIdentifier(rawSchema)) {
    throw new AssertionValidationError(`Invalid PostgreSQL schema identifier "${rawSchema}" in "${raw}"`);
  }
  if (!isValidPgIdentifier(rawTable)) {
    throw new AssertionValidationError(`Invalid PostgreSQL table identifier "${rawTable}" in "${raw}"`);
  }

  // Match PostgreSQL unquoted identifier case-folding (ASCII A-Z -> a-z).
  const schema = rawSchema.toLowerCase();
  const table = rawTable.toLowerCase();

  const expectedCount = Number(countStr);
  if (!Number.isSafeInteger(expectedCount) || expectedCount < 0) {
    throw new AssertionValidationError(`Invalid row count "${countStr}" in "${raw}"`);
  }

  return {
    raw: trimmed,
    schema,
    table,
    operator,
    expectedCount,
  };
}

export function parseSqlAssertion(raw: string): SqlAssertionSpec {
  if (raw.includes('\0')) {
    throw new AssertionValidationError(
      'Invalid --assert-sql specification: NUL bytes are not allowed',
    );
  }
  const trimmed = raw.trim();
  const eqIndex = trimmed.indexOf('=');
  if (eqIndex <= 0) {
    throw new AssertionValidationError(
      `Invalid --assert-sql specification "${raw}". Expected syntax: name=SQL (e.g. active_users=SELECT count(*) > 0 FROM users)`,
    );
  }

  const name = trimmed.slice(0, eqIndex).trim();
  const sql = trimmed.slice(eqIndex + 1).trim();

  if (!SQL_ASSERTION_NAME_REGEX.test(name)) {
    throw new AssertionValidationError(
      `Invalid --assert-sql name "${name}". Use 1-64 characters matching [a-zA-Z0-9_.-]`,
    );
  }

  if (sql.length === 0) {
    throw new AssertionValidationError(`Empty SQL query in --assert-sql "${name}="`);
  }

  return {
    raw: trimmed,
    name,
    sql,
  };
}

const ALLOWED_READ_ONLY_SQL_STARTERS = new Set(['SELECT', 'WITH', 'VALUES', 'TABLE']);

function isPgHorizSpace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0c || code === 0x0b;
}

function isPgNewline(code: number): boolean {
  return code === 0x0a || code === 0x0d;
}

function isSqlWhitespace(code: number): boolean {
  return isPgHorizSpace(code) || isPgNewline(code);
}

/**
 * Matches PostgreSQL `scan.l` `{quotecontinue}` (`{whitespace_with_newline}'`)
 * immediately after a closing `'`:
 *   horiz_space             = [ \t\f\v]
 *   newline                 = [\n\r]
 *   comment                 = --[^\n\r]*
 *   horiz_whitespace        = ({horiz_space}|{comment})
 *   space                   = [ \t\n\r\f\v]
 *   whitespace              = ({space}+|{comment})
 *   whitespace_with_newline = ({horiz_whitespace}*{newline}{whitespace}*)
 *
 * Block comments (`/* ... *\/`) are intentionally not part of `whitespace_with_newline`.
 * Returns the index of the continuation opening `'` on match, or -1 on `quotecontinuefail`
 * so the caller backtracks cleanly to immediately after the closing `'`.
 */
function findPgQuoteContinue(sql: string, afterCloseIdx: number): number {
  const len = sql.length;
  let k = afterCloseIdx;
  let sawNewline = false;

  while (k < len) {
    const code = sql.charCodeAt(k);
    if (isPgHorizSpace(code)) {
      k++;
      continue;
    }
    if (isPgNewline(code)) {
      sawNewline = true;
      k++;
      continue;
    }
    if (code === 0x2d && sql.charCodeAt(k + 1) === 0x2d) {
      k += 2;
      while (k < len && !isPgNewline(sql.charCodeAt(k))) {
        k++;
      }
      continue;
    }
    break;
  }

  if (sawNewline && k < len && sql.charCodeAt(k) === 0x27) {
    return k;
  }
  return -1;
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

function isPgDolqCont(code: number): boolean {
  return isPgIdentStart(code) || (code >= 0x30 && code <= 0x39);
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

function scanStandardSingleQuotedString(sql: string, quoteIdx: number): number {
  let i = quoteIdx + 1;
  while (i < sql.length) {
    if (sql[i] === "'") {
      if (sql[i + 1] === "'") {
        i += 2;
        continue;
      }
      return i + 1;
    }
    i++;
  }
  throw new AssertionValidationError('Unterminated single-quoted string literal in SQL assertion');
}

function scanEscapeSingleQuotedString(sql: string, quoteIdx: number): number {
  let i = quoteIdx + 1;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === '\\') {
      if (i + 1 >= sql.length) {
        throw new AssertionValidationError(
          'Unterminated escape string literal in SQL assertion',
        );
      }
      i += 2;
      continue;
    }
    if (ch === "'") {
      if (sql[i + 1] === "'") {
        i += 2;
        continue;
      }
      const afterClose = i + 1;
      const nextQuote = findPgQuoteContinue(sql, afterClose);
      if (nextQuote !== -1) {
        i = nextQuote + 1;
        continue;
      }
      return afterClose;
    }
    i++;
  }
  throw new AssertionValidationError('Unterminated escape string literal in SQL assertion');
}

function scanDoubleQuotedIdentifier(sql: string, quoteIdx: number): number {
  let i = quoteIdx + 1;
  while (i < sql.length) {
    if (sql[i] === '"') {
      if (sql[i + 1] === '"') {
        i += 2;
        continue;
      }
      return i + 1;
    }
    i++;
  }
  throw new AssertionValidationError('Unterminated double-quoted identifier in SQL assertion');
}

/**
 * Strict, linear O(N) PostgreSQL-aware lexical validator enforcing that an
 * `--assert-sql` query is a single read-only query statement (`SELECT`, `WITH`,
 * `VALUES`, `TABLE`, optionally wrapped in parentheses), with no psql backslash
 * meta-commands, no multi-statement semicolons, and no unterminated strings or
 * comments.
 */
export function validateReadOnlyAssertionSql(sql: string): void {
  if (sql.includes('\0')) {
    throw new AssertionValidationError('SQL assertion must not contain NUL bytes');
  }

  let i = 0;
  const len = sql.length;
  let firstQueryKeyword: string | null = null;
  let sawAnyToken = false;
  let sawTrailingSemicolon = false;
  let parenDepth = 0;

  while (i < len) {
    const code = sql.charCodeAt(i);
    if (isSqlWhitespace(code)) {
      i++;
      continue;
    }

    const ch = sql[i];

    // Single-line SQL comment: -- ... (terminated by \n or \r, matching PostgreSQL scan.l)
    if (ch === '-' && sql[i + 1] === '-') {
      i += 2;
      while (i < len && sql[i] !== '\n' && sql[i] !== '\r') {
        i++;
      }
      continue;
    }

    // Nested PostgreSQL block comment: /* ... */
    if (ch === '/' && sql[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (sql[i] === '*' && sql[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      if (depth !== 0) {
        throw new AssertionValidationError('Unterminated block comment in SQL assertion');
      }
      continue;
    }

    if (sawTrailingSemicolon) {
      throw new AssertionValidationError(
        'Multi-statement SQL assertions are not allowed (unexpected token after semicolon)',
      );
    }

    // Reject psql backslash meta-commands anywhere outside strings/comments
    if (ch === '\\') {
      throw new AssertionValidationError(
        'psql backslash meta-commands are not allowed in SQL assertions',
      );
    }

    // Semicolon is allowed only once as a top-level trailing statement terminator
    if (ch === ';') {
      if (!sawAnyToken || firstQueryKeyword === null) {
        throw new AssertionValidationError('Empty SQL statement before semicolon in SQL assertion');
      }
      if (parenDepth !== 0) {
        throw new AssertionValidationError(
          'Unexpected semicolon inside parentheses in SQL assertion',
        );
      }
      sawTrailingSemicolon = true;
      i++;
      continue;
    }

    if (ch === '(') {
      parenDepth++;
      sawAnyToken = true;
      i++;
      continue;
    }

    if (ch === ')') {
      if (parenDepth === 0) {
        throw new AssertionValidationError('Unmatched closing parenthesis in SQL assertion');
      }
      parenDepth--;
      sawAnyToken = true;
      i++;
      continue;
    }

    // Escape string literal: E'...' / e'...'
    if ((ch === 'E' || ch === 'e') && sql[i + 1] === "'") {
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      i = scanEscapeSingleQuotedString(sql, i + 1);
      continue;
    }

    // Unicode string or identifier literal: U&'...' / U&"..."
    if ((ch === 'U' || ch === 'u') && sql[i + 1] === '&' && (sql[i + 2] === "'" || sql[i + 2] === '"')) {
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      i =
        sql[i + 2] === "'"
          ? scanStandardSingleQuotedString(sql, i + 2)
          : scanDoubleQuotedIdentifier(sql, i + 2);
      continue;
    }

    // Bit, hex, or national string literal: B'...' / X'...' / N'...'
    if (
      (ch === 'B' || ch === 'b' || ch === 'X' || ch === 'x' || ch === 'N' || ch === 'n') &&
      sql[i + 1] === "'"
    ) {
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      i = scanStandardSingleQuotedString(sql, i + 1);
      continue;
    }

    // Standard single-quoted string literal: '...'
    if (ch === "'") {
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      i = scanStandardSingleQuotedString(sql, i);
      continue;
    }

    // Double-quoted identifier: "..."
    if (ch === '"') {
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      i = scanDoubleQuotedIdentifier(sql, i);
      continue;
    }

    // Dollar-quoted string literal: $tag$...$tag$
    if (ch === '$') {
      let tag: string | null = null;
      let tagEnd = -1;
      if (sql[i + 1] === '$') {
        tag = '$$';
        tagEnd = i + 2;
      } else if (i + 1 < len && isPgIdentStart(sql.charCodeAt(i + 1))) {
        let j = i + 2;
        while (j < len && isPgDolqCont(sql.charCodeAt(j))) {
          j++;
        }
        if (j < len && sql[j] === '$') {
          tag = sql.slice(i, j + 1);
          tagEnd = j + 1;
        }
      }
      if (tag !== null) {
        sawAnyToken = true;
        if (firstQueryKeyword === null) {
          throw new AssertionValidationError(
            'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
          );
        }
        const closeIdx = sql.indexOf(tag, tagEnd);
        if (closeIdx === -1) {
          throw new AssertionValidationError('Unterminated dollar-quoted string in SQL assertion');
        }
        i = closeIdx + tag.length;
        continue;
      }
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      i++;
      continue;
    }

    // Numeric literals (decimal, non-decimal 0x/0o/0b, and leading-dot decimals)
    // Consume `e`/`E` as exponent ONLY when followed by `[+-]?[0-9]` so edge cases
    // like `1.e'\''; ROLLBACK;` properly lex `e'\''` as an escape string literal.
    if (isAsciiDigit(code) || (ch === '.' && i + 1 < len && isAsciiDigit(sql.charCodeAt(i + 1)))) {
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        throw new AssertionValidationError(
          'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
        );
      }
      if (ch === '0' && i + 2 < len) {
        const next = sql[i + 1];
        const afterNext = sql.charCodeAt(i + 2);
        if ((next === 'x' || next === 'X') && isAsciiHexDigit(afterNext)) {
          i += 2;
          while (i < len && (isAsciiHexDigit(sql.charCodeAt(i)) || sql[i] === '_')) {
            i++;
          }
          continue;
        }
        if ((next === 'o' || next === 'O') && afterNext >= 0x30 && afterNext <= 0x37) {
          i += 2;
          while (i < len && ((sql.charCodeAt(i) >= 0x30 && sql.charCodeAt(i) <= 0x37) || sql[i] === '_')) {
            i++;
          }
          continue;
        }
        if ((next === 'b' || next === 'B') && (afterNext === 0x30 || afterNext === 0x31)) {
          i += 2;
          while (i < len && (sql[i] === '0' || sql[i] === '1' || sql[i] === '_')) {
            i++;
          }
          continue;
        }
      }

      if (ch === '.') {
        i++;
        while (i < len && (isAsciiDigit(sql.charCodeAt(i)) || sql[i] === '_')) {
          i++;
        }
      } else {
        while (i < len && (isAsciiDigit(sql.charCodeAt(i)) || sql[i] === '_')) {
          i++;
        }
        if (i < len && sql[i] === '.' && sql[i + 1] !== '.') {
          i++;
          while (i < len && (isAsciiDigit(sql.charCodeAt(i)) || sql[i] === '_')) {
            i++;
          }
        }
      }

      if (i < len && (sql[i] === 'e' || sql[i] === 'E')) {
        let expPos = i + 1;
        if (expPos < len && (sql[expPos] === '+' || sql[expPos] === '-')) {
          expPos++;
        }
        if (expPos < len && isAsciiDigit(sql.charCodeAt(expPos))) {
          i = expPos;
          while (i < len && (isAsciiDigit(sql.charCodeAt(i)) || sql[i] === '_')) {
            i++;
          }
        }
      }
      continue;
    }

    // Unquoted identifier or SQL keyword
    if (isPgIdentStart(code)) {
      const start = i;
      i++;
      while (i < len && isPgIdentCont(sql.charCodeAt(i))) {
        i++;
      }
      sawAnyToken = true;
      if (firstQueryKeyword === null) {
        const upper = sql.slice(start, i).toUpperCase();
        if (!ALLOWED_READ_ONLY_SQL_STARTERS.has(upper)) {
          throw new AssertionValidationError(
            `Disallowed SQL statement starter "${upper}" in --assert-sql. Only single read-only SELECT, WITH, VALUES, or TABLE queries are permitted.`,
          );
        }
        firstQueryKeyword = upper;
      }
      continue;
    }

    // Other punctuation / operators
    sawAnyToken = true;
    if (firstQueryKeyword === null) {
      throw new AssertionValidationError(
        'SQL assertion must start with a read-only query (SELECT, WITH, VALUES, or TABLE)',
      );
    }
    i++;
  }

  if (parenDepth !== 0) {
    throw new AssertionValidationError('Unbalanced parentheses in SQL assertion');
  }
  if (firstQueryKeyword === null) {
    throw new AssertionValidationError('SQL assertion contains no executable read-only query');
  }
}

export interface RowAssertionInventoryEntry extends TableInventoryEntry {
  rawSchema?: string;
  rawTable?: string;
}

export function evaluateRowAssertion(
  spec: RowAssertionSpec,
  tables: ReadonlyArray<RowAssertionInventoryEntry>,
): AssertionResult {
  const fqName = `${spec.schema}.${spec.table}`;
  const entry = tables.find(
    (t) => (t.rawSchema ?? t.schema) === spec.schema && (t.rawTable ?? t.table) === spec.table,
  );
  const expected = `${spec.operator} ${spec.expectedCount}`;

  if (!entry) {
    return {
      type: 'rows',
      name: `${fqName}${spec.operator}${spec.expectedCount}`,
      passed: false,
      expected,
      actual: null,
      detail: `Table "${spec.schema}"."${spec.table}" was not found in the restored database`,
    };
  }

  const actual = entry.rowCount;
  let passed = false;
  switch (spec.operator) {
    case '>=':
      passed = actual >= spec.expectedCount;
      break;
    case '==':
      passed = actual === spec.expectedCount;
      break;
    case '>':
      passed = actual > spec.expectedCount;
      break;
    case '<=':
      passed = actual <= spec.expectedCount;
      break;
    case '<':
      passed = actual < spec.expectedCount;
      break;
  }

  return {
    type: 'rows',
    name: `${fqName}${spec.operator}${spec.expectedCount}`,
    passed,
    expected,
    actual,
    detail: `${fqName} has ${actual} rows (expected ${expected})`,
  };
}

const FALSY_SQL_VALUES = new Set([
  '',
  'f',
  'false',
  '0',
  'no',
  'off',
  'null',
  'nan',
  '+nan',
  '-nan',
  'infinity',
  '+infinity',
  '-infinity',
]);
const NUMERIC_LITERAL_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

function isNumericLiteralNonZero(value: string): boolean {
  const expIdx = value.search(/[eE]/);
  const mantissa = expIdx === -1 ? value : value.slice(0, expIdx);
  return /[1-9]/.test(mantissa);
}

export function sanitizeScalarValue(rawValue: string): string {
  const singleLine = stripUnsafeControlAndBidi(rawValue).trim();
  if (singleLine.length <= 64) {
    return singleLine;
  }
  // UTF-16 surrogate-pair-safe truncation so we never emit a lone high surrogate.
  let cut = 61;
  const lastCode = singleLine.charCodeAt(cut - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut--;
  }
  return `${singleLine.slice(0, cut)}...`;
}

/**
 * Evaluates raw psql --tuples-only --no-align -F '\t' stdout for an --assert-sql query.
 * Passes when at least 1 row is returned and the first column of the first row is truthy/non-zero.
 */
export function evaluateSqlStdout(spec: SqlAssertionSpec, stdout: string): AssertionResult {
  if (stdout.length === 0) {
    return {
      type: 'sql',
      name: spec.name,
      passed: false,
      expected: 'truthy or non-zero first column',
      actual: null,
      detail: 'Query returned 0 rows',
    };
  }

  // Preserve leading empty/NULL first row while stripping only the single trailing row terminator.
  const withoutTrailingNewline = stdout.endsWith('\r\n')
    ? stdout.slice(0, -2)
    : stdout.endsWith('\n')
      ? stdout.slice(0, -1)
      : stdout;
  const rows = withoutTrailingNewline.split(/\r?\n/);

  const firstRow = rows[0] ?? '';
  const firstColRaw = firstRow.split('\t')[0] ?? '';
  const cleanedFull = stripUnsafeControlAndBidi(firstColRaw).trim();
  const lowered = cleanedFull.toLowerCase();
  const safeScalar = sanitizeScalarValue(firstColRaw);

  let passed: boolean;
  if (FALSY_SQL_VALUES.has(lowered)) {
    passed = false;
  } else if (NUMERIC_LITERAL_RE.test(cleanedFull)) {
    passed = isNumericLiteralNonZero(cleanedFull);
  } else {
    passed = true;
  }

  return {
    type: 'sql',
    name: spec.name,
    passed,
    expected: 'truthy or non-zero first column',
    actual: safeScalar,
    detail: passed
      ? `Query returned truthy value: ${safeScalar}`
      : `Query returned falsy/zero value: ${safeScalar === '' ? '(empty/null)' : safeScalar}`,
  };
}

export function evaluateRtoTarget(
  rtoMs: number,
  rtoTargetSeconds: number | null,
): { rtoTargetMs: number | null; rtoWithinTarget: boolean | null } {
  if (rtoTargetSeconds === null) {
    return {
      rtoTargetMs: null,
      rtoWithinTarget: null,
    };
  }
  const rtoTargetMs = Math.round(rtoTargetSeconds * 1000);
  if (
    !Number.isFinite(rtoTargetSeconds) ||
    rtoTargetSeconds <= 0 ||
    !Number.isSafeInteger(rtoTargetMs) ||
    rtoTargetMs < 1
  ) {
    throw new AssertionValidationError(
      `Invalid rtoTargetSeconds "${rtoTargetSeconds}". Must be a positive number resolving to at least 1 ms within safe integer bounds.`,
    );
  }
  return {
    rtoTargetMs,
    rtoWithinTarget: rtoMs <= rtoTargetMs,
  };
}
