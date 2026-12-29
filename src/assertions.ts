import {
  AssertionResult,
  RowAssertionSpec,
  RowOperator,
  SqlAssertionSpec,
  TableInventoryEntry,
} from './types.js';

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

export function evaluateRowAssertion(
  spec: RowAssertionSpec,
  tables: TableInventoryEntry[],
): AssertionResult {
  const fqName = `${spec.schema}.${spec.table}`;
  const entry = tables.find((t) => t.schema === spec.schema && t.table === spec.table);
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

const SCALAR_ANSI_OSC_RE = /(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d\r\n]*(?:\x07|\x1b\\|\x9c)?/g;
const SCALAR_ANSI_STR_CTRL_RE =
  /(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x90\x98\x9c\x9e\x9f\r\n]*(?:\x1b\\|\x9c)?/g;
const SCALAR_ANSI_CSI_RE = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g;
const SCALAR_ANSI_NF_ESC_RE = /\x1b[ -/]+[0-~]/g;
const SCALAR_ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;
const SCALAR_CTRL_AND_BIDI_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

function stripLoneSurrogates(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += input[i]! + input[i + 1]!;
        i++;
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    out += input[i]!;
  }
  return out;
}

/**
 * Strips ANSI CSI/OSC/DCS/nF/2-byte ESC sequences, C0/C1 control characters,
 * Unicode BiDi control characters (U+061C, U+200E..U+200F, U+202A..U+202E,
 * U+2066..U+2069), and lone UTF-16 surrogates.
 * When `preserveNewlines` is true, normalizes CRLF/CR to LF and preserves `\n` and `\t`
 * (suitable for multiline blocks); otherwise flattens `\r`, `\n`, and `\t` to spaces.
 */
export function stripUnsafeControlAndBidi(
  input: string,
  options?: { preserveNewlines?: boolean },
): string {
  const cleaned = stripLoneSurrogates(
    input
      .replace(SCALAR_ANSI_OSC_RE, '')
      .replace(SCALAR_ANSI_STR_CTRL_RE, '')
      .replace(SCALAR_ANSI_CSI_RE, '')
      .replace(SCALAR_ANSI_NF_ESC_RE, '')
      .replace(SCALAR_ANSI_ESC_RE, '')
      .replace(SCALAR_CTRL_AND_BIDI_RE, ''),
  );
  if (options?.preserveNewlines) {
    return cleaned.replace(/\r\n?/g, '\n');
  }
  return cleaned.replace(/[\r\n\t]+/g, ' ');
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
  const trimmed = firstColRaw.trim();
  const lowered = trimmed.toLowerCase();
  const safeScalar = sanitizeScalarValue(trimmed);

  let passed: boolean;
  if (FALSY_SQL_VALUES.has(lowered)) {
    passed = false;
  } else if (NUMERIC_LITERAL_RE.test(trimmed)) {
    passed = isNumericLiteralNonZero(trimmed);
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
