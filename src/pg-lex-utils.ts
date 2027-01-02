/**
 * Shared PostgreSQL lexical character predicates (matching PostgreSQL `scan.l`).
 *
 * Used by SQL assertion validation (`src/assertions.ts`), URI/libpq credential
 * redaction (`src/docker/url-redaction.ts`), PostgreSQL stderr diagnostic
 * redaction (`src/docker/stderr-redaction.ts`), and the plain-SQL streaming
 * restore guard (`src/docker/plain-sql-guard.ts`).
 */

export function isPgHorizSpace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0c || code === 0x0b;
}

export function isPgNewline(code: number): boolean {
  return code === 0x0a || code === 0x0d;
}

export function isSqlWhitespace(code: number): boolean {
  return isPgHorizSpace(code) || isPgNewline(code);
}

export function isPgHorizSpaceChar(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v';
}

export function isPgIdentStart(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f ||
    code >= 0x80
  );
}

export function isPgIdentCont(code: number): boolean {
  return isPgIdentStart(code) || (code >= 0x30 && code <= 0x39) || code === 0x24;
}

export function isPgDolqStart(code: number): boolean {
  return isPgIdentStart(code);
}

export function isPgDolqCont(code: number): boolean {
  return isPgIdentStart(code) || (code >= 0x30 && code <= 0x39);
}

export function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

export function isAsciiHexDigit(code: number): boolean {
  return (
    isAsciiDigit(code) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

export function isSqlIdentStartChar(ch: string): boolean {
  return isPgIdentStart(ch.charCodeAt(0));
}

export function isSqlIdentPartChar(ch: string): boolean {
  return isPgIdentCont(ch.charCodeAt(0));
}

export function isDollarTagPartChar(ch: string): boolean {
  return isPgDolqCont(ch.charCodeAt(0));
}
