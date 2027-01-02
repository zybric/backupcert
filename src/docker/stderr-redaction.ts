import {
  isAsciiDigit,
  isAsciiHexDigit,
  isPgDolqCont as isDolqCont,
  isPgDolqStart as isDolqStart,
  isPgIdentCont,
  isPgIdentStart,
} from '../pg-lex-utils.js';
import { stripUnsafeControlAndBidi } from '../sanitize.js';
import { redactSecretsAndUrlCredentials } from './url-redaction.js';

const MAX_STDERR_CHARS = 2000;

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

export const MAX_HEADER_SCAN_CHARS = 512;
const MAX_BODY_PREFIX_CHARS = 384;
const MAX_DETAIL_SUFFIX_TAIL_CHARS = 384;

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

export function parsePgDiagnosticLine(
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
