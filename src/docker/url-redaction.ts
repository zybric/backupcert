import { isAsciiDigit, isAsciiHexDigit } from '../pg-lex-utils.js';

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

export function redactSecretsAndUrlCredentials(input: string, secrets: string[]): string {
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
