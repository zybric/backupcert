import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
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

export class KeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyError';
  }
}

/**
 * Deterministic recursive canonical JSON serialization with lexicographically
 * sorted object keys (UTF-16 code unit order, locale-independent).
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) {
    return 'null';
  }

  const valueType = typeof value;
  if (valueType === 'boolean' || valueType === 'string') {
    return JSON.stringify(value);
  }

  if (valueType === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new Error('Cannot canonicalize non-finite number');
    }
    if (Object.is(value, -0)) {
      return '0';
    }
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item)));
    return `[${items.join(',')}]`;
  }

  if (valueType === 'object') {
    if (value instanceof Date) {
      return JSON.stringify(value.toISOString());
    }
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    const parts = keys.map((key) => `${JSON.stringify(key)}:${canonicalizeJson(record[key])}`);
    return `{${parts.join(',')}}`;
  }

  throw new Error(`Unsupported value type for canonical JSON: ${valueType}`);
}

export function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export async function sha256File(filePath: string): Promise<{ sha256: string; sizeBytes: number }> {
  const stats = await fsp.stat(filePath);
  if (!stats.isFile()) {
    throw new Error(`Path is not a regular file: ${filePath}`);
  }

  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    let sizeBytes = 0;

    stream.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      sizeBytes += buf.length;
      hash.update(buf);
    });

    stream.on('error', (err) => reject(err));
    stream.on('end', () => {
      resolve({
        sha256: hash.digest('hex'),
        sizeBytes,
      });
    });
  });
}

export function computePublicKeyFingerprint(publicKey: crypto.KeyObject | string): string {
  const keyObj = typeof publicKey === 'string' ? crypto.createPublicKey(publicKey) : publicKey;
  if (keyObj.asymmetricKeyType !== 'ed25519') {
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
    pem = await fsp.readFile(keyPath, 'utf8');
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
    pem = await fsp.readFile(pubKeyPath, 'utf8');
  } catch (err) {
    throw new KeyError(`Failed to read public key file "${pubKeyPath}": ${(err as Error).message}`);
  }

  let publicKey: crypto.KeyObject;
  try {
    publicKey = crypto.createPublicKey(pem);
  } catch (err) {
    throw new KeyError(`Invalid public key PEM in "${pubKeyPath}": ${(err as Error).message}`);
  }

  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new KeyError(
      `Public key in "${pubKeyPath}" must be Ed25519 (found ${publicKey.asymmetricKeyType ?? 'unknown'})`,
    );
  }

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
  const usedPinnedKey = typeof pinnedPublicKeyPem === 'string' && pinnedPublicKeyPem.length > 0;
  const drillId = typeof report.drillId === 'string' ? report.drillId : null;
  const status = typeof report.status === 'string' ? report.status : null;

  if (sigAlg !== 'Ed25519') {
    errors.push(`Unsupported signature algorithm "${sigAlg}" (expected "Ed25519")`);
  }

  let embeddedKey: crypto.KeyObject | null = null;
  let embeddedFingerprint: string | null = null;
  try {
    embeddedKey = crypto.createPublicKey(sigPublicKeyPem);
    if (embeddedKey.asymmetricKeyType !== 'ed25519') {
      errors.push(`Embedded public key must be Ed25519 (found ${embeddedKey.asymmetricKeyType ?? 'unknown'})`);
      embeddedKey = null;
    } else {
      embeddedFingerprint = computePublicKeyFingerprint(embeddedKey);
      if (embeddedFingerprint !== sigFingerprint) {
        errors.push('Embedded publicKeyFingerprintSha256 does not match embedded publicKeyPem');
      }
    }
  } catch (err) {
    errors.push(`Invalid embedded publicKeyPem: ${(err as Error).message}`);
  }

  // Verify embedded report.signing consistency if present.
  if (isPlainObject(report.signing)) {
    if (report.signing.keyMode !== sigKeyMode) {
      errors.push('report.signing.keyMode does not match signature.keyMode');
    }
    if (report.signing.publicKeyFingerprintSha256 !== sigFingerprint) {
      errors.push('report.signing.publicKeyFingerprintSha256 does not match signature.publicKeyFingerprintSha256');
    }
  }

  let verifyingKey: crypto.KeyObject | null = embeddedKey;
  if (usedPinnedKey) {
    let pinnedKey: crypto.KeyObject;
    try {
      pinnedKey = crypto.createPublicKey(pinnedPublicKeyPem);
      if (pinnedKey.asymmetricKeyType !== 'ed25519') {
        throw new KeyError(`Pinned public key must be Ed25519 (found ${pinnedKey.asymmetricKeyType ?? 'unknown'})`);
      }
    } catch (err) {
      throw new KeyError(`Invalid pinned public key: ${(err as Error).message}`);
    }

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
    errors.push(`Failed to canonicalize report: ${(err as Error).message}`);
  }

  const sigBytes = Buffer.from(sigValueBase64, 'base64');
  const normalizedBase64 = sigBytes.toString('base64');
  if (sigBytes.length !== 64 || normalizedBase64 !== sigValueBase64.replace(/\s+/g, '')) {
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
    publicKeyFingerprintSha256: embeddedFingerprint ?? sigFingerprint,
    keyMode: sigKeyMode,
    status,
    drillId,
  };
}
