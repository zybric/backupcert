import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import { stripUnsafeControlAndBidi } from './sanitize.js';
import {
  BackupCertReport,
  SCHEMA_VERSION,
  SignedReportEnvelope,
  SigningKeyMode,
  VerifySigResult,
} from './types.js';

export class ReportFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReportFormatError';
  }
}

export class DuplicateJsonKeyError extends ReportFormatError {
  readonly key: string;

  constructor(key: string) {
    super(`Duplicate JSON object key detected: ${JSON.stringify(stripUnsafeControlAndBidi(key))}`);
    this.name = 'DuplicateJsonKeyError';
    this.key = key;
  }
}

export class KeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyError';
  }
}

/**
 * Parses a JSON string while strictly rejecting duplicate object keys at any
 * nesting depth. Decodes JSON string escapes (including \uXXXX sequences) so
 * equivalent keys such as "status" and "\u0073tatus" are detected as duplicates.
 */
export function parseJsonNoDuplicateKeys(rawJson: string): unknown {
  // Let V8 validate full RFC 8259 JSON syntax first.
  const parsed: unknown = JSON.parse(rawJson);

  type Frame =
    | { kind: 'object'; keys: Set<string>; expectingKey: boolean }
    | { kind: 'array' };

  const stack: Frame[] = [];
  const len = rawJson.length;
  let i = 0;

  while (i < len) {
    const ch = rawJson.charCodeAt(i);

    // Skip JSON whitespace: space (0x20), tab (0x09), LF (0x0A), CR (0x0D)
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i++;
      continue;
    }

    if (ch === 0x7b) {
      // '{'
      stack.push({ kind: 'object', keys: new Set<string>(), expectingKey: true });
      i++;
      continue;
    }

    if (ch === 0x7d) {
      // '}'
      stack.pop();
      i++;
      continue;
    }

    if (ch === 0x5b) {
      // '['
      stack.push({ kind: 'array' });
      i++;
      continue;
    }

    if (ch === 0x5d) {
      // ']'
      stack.pop();
      i++;
      continue;
    }

    if (ch === 0x3a) {
      // ':'
      const top = stack[stack.length - 1];
      if (top && top.kind === 'object') {
        top.expectingKey = false;
      }
      i++;
      continue;
    }

    if (ch === 0x2c) {
      // ','
      const top = stack[stack.length - 1];
      if (top && top.kind === 'object') {
        top.expectingKey = true;
      }
      i++;
      continue;
    }

    if (ch === 0x22) {
      // '"' — scan JSON string literal
      const start = i;
      i++;
      while (i < len) {
        const sc = rawJson.charCodeAt(i);
        if (sc === 0x5c) {
          // '\' — skip escaped character
          i += 2;
          continue;
        }
        if (sc === 0x22) {
          // closing '"'
          break;
        }
        i++;
      }
      const end = i;
      i++;

      const top = stack[stack.length - 1];
      if (top && top.kind === 'object' && top.expectingKey) {
        const decodedKey = JSON.parse(rawJson.slice(start, end + 1)) as string;
        if (top.keys.has(decodedKey)) {
          throw new DuplicateJsonKeyError(decodedKey);
        }
        top.keys.add(decodedKey);
        top.expectingKey = false;
      }
      continue;
    }

    // Primitive literal (number, true, false, null): advance to next delimiter
    i++;
    while (i < len) {
      const pc = rawJson.charCodeAt(i);
      if (
        pc === 0x20 ||
        pc === 0x09 ||
        pc === 0x0a ||
        pc === 0x0d ||
        pc === 0x2c ||
        pc === 0x7d ||
        pc === 0x5d ||
        pc === 0x3a
      ) {
        break;
      }
      i++;
    }
  }

  return parsed;
}

/**
 * Deterministic iterative canonical JSON serialization with lexicographically
 * sorted object keys (UTF-16 code unit order, locale-independent).
 * Uses an explicit heap stack so deeply nested JSON cannot overflow the JS call stack.
 */
export function canonicalizeJson(rootValue: unknown): string {
  type Frame =
    | { kind: 'array'; items: unknown[]; index: number }
    | { kind: 'object'; record: Record<string, unknown>; keys: string[]; index: number };

  const out: string[] = [];
  const stack: Frame[] = [];
  const activeObjects = new Set<object>();

  const emitValue = (value: unknown, inArray: boolean): void => {
    if (value === null || (inArray && value === undefined)) {
      out.push('null');
      return;
    }

    const valueType = typeof value;
    if (valueType === 'boolean' || valueType === 'string') {
      out.push(JSON.stringify(value));
      return;
    }

    if (valueType === 'number') {
      if (!Number.isFinite(value as number)) {
        throw new Error('Cannot canonicalize non-finite number');
      }
      if (Object.is(value, -0)) {
        out.push('0');
        return;
      }
      out.push(JSON.stringify(value));
      return;
    }

    if (valueType === 'object') {
      if (value instanceof Date) {
        out.push(JSON.stringify(value.toISOString()));
        return;
      }
      const objRef = value as object;
      if (activeObjects.has(objRef)) {
        throw new Error('Cannot canonicalize circular structure');
      }
      activeObjects.add(objRef);

      if (Array.isArray(value)) {
        out.push('[');
        stack.push({ kind: 'array', items: value, index: 0 });
        return;
      }

      const record = value as Record<string, unknown>;
      const keys = Object.keys(record)
        .filter((k) => record[k] !== undefined)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      out.push('{');
      stack.push({ kind: 'object', record, keys, index: 0 });
      return;
    }

    throw new Error(`Unsupported value type for canonical JSON: ${valueType}`);
  };

  emitValue(rootValue, false);

  while (stack.length > 0) {
    const top = stack[stack.length - 1]!;
    if (top.kind === 'array') {
      if (top.index >= top.items.length) {
        out.push(']');
        activeObjects.delete(top.items);
        stack.pop();
        continue;
      }
      if (top.index > 0) {
        out.push(',');
      }
      const item = top.items[top.index];
      top.index++;
      emitValue(item, true);
    } else {
      if (top.index >= top.keys.length) {
        out.push('}');
        activeObjects.delete(top.record);
        stack.pop();
        continue;
      }
      if (top.index > 0) {
        out.push(',');
      }
      const key = top.keys[top.index]!;
      top.index++;
      out.push(`${JSON.stringify(key)}:`);
      emitValue(top.record[key], false);
    }
  }

  return out.join('');
}

export function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export const MAX_KEY_FILE_BYTES = 1024 * 1024;
export const MAX_REPORT_FILE_BYTES = 32 * 1024 * 1024;

/**
 * Reads a UTF-8 regular file without blocking on POSIX FIFOs or special device files,
 * enforcing a bounded maximum byte limit to prevent OOM on oversized files.
 * Follows symlinks to regular files while rejecting FIFOs, sockets, devices, directories,
 * and symlinks targeting non-regular files.
 */
export async function readRegularFileUtf8(
  filePath: string,
  maxBytes = MAX_REPORT_FILE_BYTES,
): Promise<string> {
  const preStats = await fsp.stat(filePath);
  if (!preStats.isFile()) {
    throw new Error(`Path is not a regular file: ${filePath}`);
  }
  if (preStats.size > maxBytes) {
    throw new Error(
      `File "${filePath}" exceeds maximum allowed size of ${maxBytes} bytes (${preStats.size} bytes)`,
    );
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);
  const fh = await fsp.open(filePath, openFlags);
  try {
    const stats = await fh.stat();
    if (!stats.isFile()) {
      throw new Error(`Path is not a regular file: ${filePath}`);
    }
    if (stats.size > maxBytes) {
      throw new Error(
        `File "${filePath}" exceeds maximum allowed size of ${maxBytes} bytes (${stats.size} bytes)`,
      );
    }
    const chunks: Buffer[] = [];
    const chunkBuf = Buffer.allocUnsafe(64 * 1024);
    let totalBytes = 0;
    while (true) {
      const toRead = Math.min(chunkBuf.length, maxBytes - totalBytes + 1);
      const { bytesRead } = await fh.read(chunkBuf, 0, toRead, totalBytes);
      if (bytesRead === 0) {
        break;
      }
      totalBytes += bytesRead;
      if (totalBytes > maxBytes) {
        throw new Error(
          `File "${filePath}" exceeds maximum allowed size of ${maxBytes} bytes`,
        );
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, totalBytes).toString('utf8');
  } finally {
    await fh.close();
  }
}

export async function sha256File(filePath: string): Promise<{ sha256: string; sizeBytes: number }> {
  const preStats = await fsp.stat(filePath);
  if (!preStats.isFile()) {
    throw new Error(`Path is not a regular file: ${filePath}`);
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);
  const fh = await fsp.open(filePath, openFlags);
  try {
    const stats = await fh.stat();
    if (!stats.isFile()) {
      throw new Error(`Path is not a regular file: ${filePath}`);
    }
    const hash = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(64 * 1024);
    let sizeBytes = 0;
    while (true) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, sizeBytes);
      if (bytesRead === 0) {
        break;
      }
      hash.update(buf.subarray(0, bytesRead));
      sizeBytes += bytesRead;
    }
    return {
      sha256: hash.digest('hex'),
      sizeBytes,
    };
  } finally {
    await fh.close();
  }
}

const STRICT_SPKI_PEM_RE =
  /^\s*-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PUBLIC KEY-----\s*$/;
const PRIVATE_KEY_PEM_HEADER_RE = /-----BEGIN\b[^-]*PRIVATE KEY-----/i;
const STRICT_CANONICAL_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function parseStrictEd25519PublicKeyPem(pem: string, contextLabel: string): crypto.KeyObject {
  if (PRIVATE_KEY_PEM_HEADER_RE.test(pem)) {
    throw new KeyError(
      `${contextLabel} must be an SPKI PUBLIC KEY PEM, not a PRIVATE KEY`,
    );
  }
  if (!STRICT_SPKI_PEM_RE.test(pem)) {
    throw new KeyError(
      `${contextLabel} must contain a single SPKI -----BEGIN PUBLIC KEY----- PEM block`,
    );
  }

  let keyObj: crypto.KeyObject;
  try {
    keyObj = crypto.createPublicKey({ key: pem, format: 'pem', type: 'spki' });
  } catch (err) {
    throw new KeyError(`Invalid public key PEM in ${contextLabel}: ${(err as Error).message}`);
  }

  if (keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new KeyError(
      `${contextLabel} must be an Ed25519 public key (found ${keyObj.asymmetricKeyType ?? 'unknown'})`,
    );
  }

  return keyObj;
}

export function computePublicKeyFingerprint(publicKey: crypto.KeyObject | string): string {
  const keyObj =
    typeof publicKey === 'string'
      ? parseStrictEd25519PublicKeyPem(publicKey, 'Public key')
      : publicKey;
  if (keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new KeyError(`Expected Ed25519 public key, got ${keyObj.asymmetricKeyType ?? 'unknown'}`);
  }
  const spkiDer = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(spkiDer);
}

export interface GeneratedKeyPair {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  privateKeyPem: string;
  publicKeyPem: string;
  publicKeyFingerprintSha256: string;
}

export function generateEd25519KeyPair(): GeneratedKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyFingerprintSha256 = computePublicKeyFingerprint(publicKey);

  return {
    privateKey,
    publicKey,
    privateKeyPem,
    publicKeyPem,
    publicKeyFingerprintSha256,
  };
}

export async function loadPrivateKey(keyPath: string): Promise<{
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  publicKeyFingerprintSha256: string;
}> {
  let pem: string;
  try {
    pem = await readRegularFileUtf8(keyPath, MAX_KEY_FILE_BYTES);
  } catch (err) {
    throw new KeyError(`Failed to read private key file "${keyPath}": ${(err as Error).message}`);
  }

  let privateKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey(pem);
  } catch (err) {
    throw new KeyError(`Invalid private key PEM in "${keyPath}": ${(err as Error).message}`);
  }

  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new KeyError(
      `Private key in "${keyPath}" must be Ed25519 (found ${privateKey.asymmetricKeyType ?? 'unknown'})`,
    );
  }

  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyFingerprintSha256 = computePublicKeyFingerprint(publicKey);

  return {
    privateKey,
    publicKey,
    publicKeyPem,
    publicKeyFingerprintSha256,
  };
}

export async function loadPublicKey(pubKeyPath: string): Promise<{
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  publicKeyFingerprintSha256: string;
}> {
  let pem: string;
  try {
    pem = await readRegularFileUtf8(pubKeyPath, MAX_KEY_FILE_BYTES);
  } catch (err) {
    throw new KeyError(`Failed to read public key file "${pubKeyPath}": ${(err as Error).message}`);
  }

  const publicKey = parseStrictEd25519PublicKeyPem(pem, `Public key file "${pubKeyPath}"`);

  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyFingerprintSha256 = computePublicKeyFingerprint(publicKey);

  return {
    publicKey,
    publicKeyPem,
    publicKeyFingerprintSha256,
  };
}

export function signReport(
  report: BackupCertReport,
  privateKey: crypto.KeyObject,
  keyMode: SigningKeyMode,
): SignedReportEnvelope {
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new KeyError(`Signing key must be Ed25519 (found ${privateKey.asymmetricKeyType ?? 'unknown'})`);
  }

  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyFingerprintSha256 = computePublicKeyFingerprint(publicKey);

  // Ensure report.signing metadata aligns with signing key before canonicalizing.
  const finalizedReport: BackupCertReport = {
    ...report,
    signing: {
      keyMode,
      algorithm: 'Ed25519',
      publicKeyFingerprintSha256,
    },
  };

  const canonical = canonicalizeJson(finalizedReport);
  const canonicalBytes = Buffer.from(canonical, 'utf8');
  const payloadSha256 = sha256Hex(canonicalBytes);
  const signatureBytes = crypto.sign(null, canonicalBytes, privateKey);

  return {
    schemaVersion: SCHEMA_VERSION,
    report: finalizedReport,
    signature: {
      algorithm: 'Ed25519',
      keyMode,
      publicKeyPem,
      publicKeyFingerprintSha256,
      payloadSha256,
      valueBase64: signatureBytes.toString('base64'),
    },
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const ALLOWED_ENVELOPE_KEYS = new Set(['schemaVersion', 'report', 'signature']);
const ALLOWED_SIGNATURE_KEYS = new Set([
  'algorithm',
  'keyMode',
  'publicKeyPem',
  'publicKeyFingerprintSha256',
  'payloadSha256',
  'valueBase64',
]);

export function verifySignedReport(envelope: unknown, pinnedPublicKeyPem?: string): VerifySigResult {
  if (!isPlainObject(envelope)) {
    throw new ReportFormatError('Report file must contain a JSON object');
  }

  const { schemaVersion, report, signature } = envelope;
  if (typeof schemaVersion !== 'string' || !isPlainObject(report) || !isPlainObject(signature)) {
    throw new ReportFormatError('Report envelope is missing required fields (schemaVersion, report, signature)');
  }

  const sigAlg = signature.algorithm;
  const sigKeyMode = signature.keyMode;
  const sigPublicKeyPem = signature.publicKeyPem;
  const sigFingerprint = signature.publicKeyFingerprintSha256;
  const sigPayloadSha256 = signature.payloadSha256;
  const sigValueBase64 = signature.valueBase64;

  if (
    typeof sigAlg !== 'string' ||
    typeof sigKeyMode !== 'string' ||
    typeof sigPublicKeyPem !== 'string' ||
    typeof sigFingerprint !== 'string' ||
    typeof sigPayloadSha256 !== 'string' ||
    typeof sigValueBase64 !== 'string'
  ) {
    throw new ReportFormatError('Report signature block is missing required string fields');
  }

  const errors: string[] = [];
  const usedPinnedKey = pinnedPublicKeyPem !== undefined;
  if (usedPinnedKey && (typeof pinnedPublicKeyPem !== 'string' || pinnedPublicKeyPem.trim().length === 0)) {
    throw new KeyError('Pinned --pubkey must be a non-empty Ed25519 SPKI PUBLIC KEY PEM');
  }
  const drillId =
    typeof report.drillId === 'string' ? stripUnsafeControlAndBidi(report.drillId) : null;
  const rawStatus = report.status;
  const status = rawStatus === 'PASS' || rawStatus === 'FAIL' ? rawStatus : null;

  if (schemaVersion !== SCHEMA_VERSION) {
    errors.push(
      `Unsupported schemaVersion "${stripUnsafeControlAndBidi(schemaVersion)}" (expected "${SCHEMA_VERSION}")`,
    );
  }

  for (const key of Object.keys(envelope)) {
    if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
      errors.push(`Unexpected property "${stripUnsafeControlAndBidi(key)}" in report envelope`);
    }
  }

  for (const key of Object.keys(signature)) {
    if (!ALLOWED_SIGNATURE_KEYS.has(key)) {
      errors.push(`Unexpected property "${stripUnsafeControlAndBidi(key)}" in signature block`);
    }
  }

  if (status === null) {
    const renderedStatus =
      typeof rawStatus === 'string'
        ? `"${stripUnsafeControlAndBidi(rawStatus)}"`
        : rawStatus === null
          ? 'null'
          : typeof rawStatus;
    errors.push(`Unsupported report.status ${renderedStatus} (expected "PASS" or "FAIL")`);
  }

  if (sigAlg !== 'Ed25519') {
    errors.push(
      `Unsupported signature algorithm "${stripUnsafeControlAndBidi(sigAlg)}" (expected "Ed25519")`,
    );
  }

  if (sigKeyMode !== 'provided' && sigKeyMode !== 'ephemeral') {
    errors.push(
      `Unsupported signature keyMode "${stripUnsafeControlAndBidi(sigKeyMode)}" (expected "provided" or "ephemeral")`,
    );
  }

  let embeddedKey: crypto.KeyObject | null = null;
  let embeddedFingerprint: string | null = null;
  try {
    embeddedKey = parseStrictEd25519PublicKeyPem(sigPublicKeyPem, 'Embedded signature.publicKeyPem');
    embeddedFingerprint = computePublicKeyFingerprint(embeddedKey);
    if (embeddedFingerprint !== sigFingerprint) {
      errors.push('Embedded publicKeyFingerprintSha256 does not match embedded publicKeyPem');
    }
  } catch (err) {
    errors.push(`Invalid embedded publicKeyPem: ${stripUnsafeControlAndBidi((err as Error).message)}`);
  }

  // Verify embedded report.signing consistency.
  if (!isPlainObject(report.signing)) {
    errors.push('report.signing metadata block is missing or invalid');
  } else {
    if (report.signing.algorithm !== 'Ed25519') {
      errors.push('report.signing.algorithm does not match "Ed25519"');
    }
    if (report.signing.keyMode !== sigKeyMode) {
      errors.push('report.signing.keyMode does not match signature.keyMode');
    }
    if (report.signing.publicKeyFingerprintSha256 !== sigFingerprint) {
      errors.push('report.signing.publicKeyFingerprintSha256 does not match signature.publicKeyFingerprintSha256');
    }
  }

  let verifyingKey: crypto.KeyObject | null = embeddedKey;
  if (usedPinnedKey) {
    const pinnedKey = parseStrictEd25519PublicKeyPem(pinnedPublicKeyPem as string, 'Pinned --pubkey');

    const pinnedDer = pinnedKey.export({ type: 'spki', format: 'der' });
    if (embeddedKey) {
      const embeddedDer = embeddedKey.export({ type: 'spki', format: 'der' });
      if (!pinnedDer.equals(embeddedDer)) {
        errors.push('Public key mismatch: report embedded public key does not match pinned --pubkey');
      }
    }
    verifyingKey = pinnedKey;
  }

  let computedPayloadSha256: string | null = null;
  let canonicalBytes: Buffer | null = null;
  try {
    const canonical = canonicalizeJson(report);
    canonicalBytes = Buffer.from(canonical, 'utf8');
    computedPayloadSha256 = sha256Hex(canonicalBytes);
    if (computedPayloadSha256 !== sigPayloadSha256) {
      errors.push('Payload SHA-256 mismatch: report content has been modified');
    }
  } catch (err) {
    errors.push(`Failed to canonicalize report: ${stripUnsafeControlAndBidi((err as Error).message)}`);
  }

  const sigBytes = STRICT_CANONICAL_BASE64_RE.test(sigValueBase64)
    ? Buffer.from(sigValueBase64, 'base64')
    : null;
  if (!sigBytes || sigBytes.length !== 64 || sigBytes.toString('base64') !== sigValueBase64) {
    errors.push('Invalid Ed25519 signature encoding or length');
  } else if (verifyingKey && canonicalBytes) {
    const sigValid = crypto.verify(null, canonicalBytes, verifyingKey, sigBytes);
    if (!sigValid) {
      errors.push('Ed25519 signature verification failed');
    }
  }

  const valid = errors.length === 0;
  const warning =
    valid && !usedPinnedKey
      ? 'Verified against embedded public key; pass --pubkey <file> to pin trusted signing key'
      : null;

  return {
    valid,
    usedPinnedKey,
    warning,
    errors,
    payloadSha256: computedPayloadSha256,
    publicKeyFingerprintSha256: embeddedFingerprint ?? stripUnsafeControlAndBidi(sigFingerprint),
    keyMode: stripUnsafeControlAndBidi(sigKeyMode),
    status,
    drillId,
  };
}
