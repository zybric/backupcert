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
  if (!SURROGATE_RE.test(input)) {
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

export function isValidDockerImageRef(raw: string): boolean {
  if (raw.length === 0) {
    return false;
  }
  if (ANY_UNSAFE_OR_SURROGATE_RE.test(raw) || /[\r\n\u2028\u2029]/.test(raw)) {
    return false;
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('-')) {
    return false;
  }
  if (UNSAFE_IMAGE_CHAR_RE.test(trimmed) || hasLoneSurrogate(trimmed)) {
    return false;
  }
  return true;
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
 * When `preserveNewlines` is true, strips U+2028/U+2029, normalizes CRLF/CR to LF,
 * and preserves `\n` and `\t` (suitable for multiline blocks); otherwise flattens
 * `\r`, `\n`, `\t`, and Unicode line/paragraph separators to spaces.
 */
export function stripUnsafeControlAndBidi(
  input: string,
  options?: { preserveNewlines?: boolean },
): string {
  const cleaned = ANY_UNSAFE_OR_SURROGATE_RE.test(input)
    ? stripLoneSurrogates(
        input
          .replace(ANSI_OSC_RE, '')
          .replace(ANSI_STR_CTRL_RE, '')
          .replace(ANSI_CSI_RE, '')
          .replace(ANSI_NF_ESC_RE, '')
          .replace(ANSI_ESC_RE, '')
          .replace(CTRL_AND_BIDI_RE, ''),
      )
    : input;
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
