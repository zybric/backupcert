import { Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import {
  isDollarTagPartChar,
  isPgHorizSpaceChar,
  isSqlIdentPartChar,
  isSqlIdentStartChar,
} from '../pg-lex-utils.js';

const MAX_PLAIN_SQL_META_LINE_CHARS = 256;
const MAX_DOLLAR_TAG_CHARS = 128;
const PG_DUMP_RESTRICT_LINE_RE = /^\\restrict[ \t]+([A-Za-z0-9]{1,128})[ \t]*$/;
const PG_DUMP_UNRESTRICT_LINE_RE = /^\\unrestrict[ \t]+([A-Za-z0-9]{1,128})[ \t]*$/;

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
