// Linear regexes for stripping ANSI OSC (BEL / 7-bit ST / 8-bit ST / unterminated),
// DCS/SOS/PM/APC control strings, 7-bit/8-bit CSI, ECMA-48 nF ESC sequences,
// 2-byte ESC sequences, C0/C1 control characters, and Unicode BiDi controls.
// All character classes are pairwise disjoint to guarantee O(N) linear execution.
export const ANSI_OSC_RE = /(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d\r\n]*(?:\x07|\x1b\\|\x9c)?/g;
export const ANSI_STR_CTRL_RE =
  /(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x90\x98\x9c\x9e\x9f\r\n]*(?:\x1b\\|\x9c)?/g;
export const ANSI_CSI_RE = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g;
export const ANSI_NF_ESC_RE = /\x1b[ -/]+[0-~]/g;
export const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;
export const CTRL_AND_BIDI_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

const SURROGATE_RE = /[\ud800-\udfff]/;
const ANY_UNSAFE_OR_SURROGATE_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]/;

/**
 * Matches whitespace, C0/C1 control characters, Unicode BiDi controls, and
 * Unicode line/paragraph separators that are forbidden in strict identifiers
 * such as Docker image references (--pg-image).
 */
export const UNSAFE_IMAGE_CHAR_RE =
  /[\s\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/;

export function hasLoneSurrogate(input: string): boolean {
  if (typeof input !== 'string' || !SURROGATE_RE.test(input)) {
    return false;
  }
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

const STRICT_ASCII_DOCKER_IMAGE_RE = /^[\x21-\x7e]+$/;

export function isValidDockerImageRef(raw: string): boolean {
  if (typeof raw !== 'string' || raw.length === 0 || raw.startsWith('-')) {
    return false;
  }
  return STRICT_ASCII_DOCKER_IMAGE_RE.test(raw);
}

function coerceToString(input: unknown): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input === null) {
    return 'null';
  }
  if (input === undefined) {
    return 'undefined';
  }
  if (
    typeof input === 'number' ||
    typeof input === 'boolean' ||
    typeof input === 'bigint' ||
    typeof input === 'symbol'
  ) {
    return String(input);
  }
  try {
    return String(input);
  } catch {
    try {
      return Object.prototype.toString.call(input);
    } catch {
      return '[unprintable object]';
    }
  }
}

function stripLoneSurrogates(input: string): string {
  if (!SURROGATE_RE.test(input)) {
    return input;
  }
  let out = '';
  let lastIdx = 0;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      out += input.slice(lastIdx, i);
      lastIdx = i + 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      out += input.slice(lastIdx, i);
      lastIdx = i + 1;
    }
  }
  return lastIdx === 0 ? input : out + input.slice(lastIdx);
}

/**
 * Strips ANSI CSI/OSC/DCS/nF/2-byte ESC sequences, C0/C1 control characters,
 * Unicode BiDi control characters (U+061C, U+200E..U+200F, U+202A..U+202E,
 * U+2066..U+2069), and lone UTF-16 surrogates.
 * Coerces non-string inputs safely once before sanitization so coerced values
 * (Error instances, boxed Strings, arrays, objects with custom toString/valueOf,
 * Buffers, Uint8Arrays, primitives, null/undefined) can never bypass stripping.
 * When `preserveNewlines` is true, strips U+2028/U+2029, normalizes CRLF/CR to LF,
 * and preserves `\n` and `\t` (suitable for multiline blocks); otherwise flattens
 * `\r`, `\n`, `\t`, and Unicode line/paragraph separators to spaces.
 */
export function stripUnsafeControlAndBidi(
  input: unknown,
  options?: { preserveNewlines?: boolean },
): string {
  const str = coerceToString(input);
  const cleaned = ANY_UNSAFE_OR_SURROGATE_RE.test(str)
    ? stripLoneSurrogates(
        str
          .replace(ANSI_OSC_RE, '')
          .replace(ANSI_STR_CTRL_RE, '')
          .replace(ANSI_CSI_RE, '')
          .replace(ANSI_NF_ESC_RE, '')
          .replace(ANSI_ESC_RE, '')
          .replace(CTRL_AND_BIDI_RE, ''),
      )
    : str;
  if (options?.preserveNewlines) {
    const noUnicodeLineSeps =
      cleaned.includes('\u2028') || cleaned.includes('\u2029')
        ? cleaned.replace(/[\u2028\u2029]/g, '')
        : cleaned;
    return noUnicodeLineSeps.includes('\r')
      ? noUnicodeLineSeps.replace(/\r\n?/g, '\n')
      : noUnicodeLineSeps;
  }
  return cleaned.replace(/[\r\n\t\u2028\u2029]+/g, ' ');
}

const MAX_JSON_SANITIZE_DEPTH = 128;

/**
 * Recursively sanitizes any JSON-serializable value (including nested objects,
 * object keys, arrays, boxed primitives, Errors, Buffers/Uint8Arrays, Dates,
 * and custom toJSON() outputs) through `stripUnsafeControlAndBidi` while
 * preserving valid JSON structure and primitive types.
 */
export function sanitizeJsonValue(value: unknown): unknown {
  const active = new Set<object>();

  const visit = (current: unknown, depth: number): unknown => {
    if (depth > MAX_JSON_SANITIZE_DEPTH) {
      return '[MaxDepth]';
    }
    if (typeof current === 'string') {
      return stripUnsafeControlAndBidi(current);
    }
    if (current === null || typeof current === 'boolean') {
      return current;
    }
    if (typeof current === 'number') {
      return Number.isFinite(current) ? current : null;
    }
    if (current === undefined || typeof current === 'function' || typeof current === 'symbol') {
      return undefined;
    }
    if (typeof current === 'bigint') {
      return stripUnsafeControlAndBidi(current.toString());
    }
    if (current instanceof String) {
      return stripUnsafeControlAndBidi(current.valueOf());
    }
    if (current instanceof Number) {
      const n = current.valueOf();
      return Number.isFinite(n) ? n : null;
    }
    if (current instanceof Boolean) {
      return current.valueOf();
    }
    if (current instanceof Error || Buffer.isBuffer(current) || ArrayBuffer.isView(current)) {
      return stripUnsafeControlAndBidi(current);
    }
    if (current instanceof Date) {
      return Number.isFinite(current.getTime())
        ? stripUnsafeControlAndBidi(current.toISOString())
        : null;
    }

    const obj = current as object;
    if (active.has(obj)) {
      return '[Circular]';
    }
    active.add(obj);
    try {
      const maybeToJson = (obj as { toJSON?: unknown }).toJSON;
      if (typeof maybeToJson === 'function') {
        try {
          const converted: unknown = (maybeToJson as () => unknown).call(obj);
          if (converted !== obj) {
            return visit(converted, depth + 1);
          }
        } catch {
          return stripUnsafeControlAndBidi(obj);
        }
      }

      if (Array.isArray(obj)) {
        return obj.map((item) => {
          const sanitizedItem = visit(item, depth + 1);
          return sanitizedItem === undefined ? null : sanitizedItem;
        });
      }

      const record = obj as Record<string, unknown>;
      const out = Object.create(null) as Record<string, unknown>;
      for (const rawKey of Object.keys(record)) {
        let rawVal: unknown;
        try {
          rawVal = record[rawKey];
        } catch {
          rawVal = '[unreadable property]';
        }
        const sanitizedVal = visit(rawVal, depth + 1);
        if (sanitizedVal === undefined) {
          continue;
        }
        const safeKey = stripUnsafeControlAndBidi(rawKey);
        Object.defineProperty(out, safeKey, {
          value: sanitizedVal,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    } finally {
      active.delete(obj);
    }
  };

  return visit(value, 0);
}

/**
 * Serializes a value to compact (or formatted) valid JSON after recursively
 * sanitizing all strings, keys, and coerced non-string values.
 */
export function serializeSanitizedJson(value: unknown, space?: string | number): string {
  const sanitized = sanitizeJsonValue(value);
  return JSON.stringify(sanitized === undefined ? null : sanitized, null, space);
}
