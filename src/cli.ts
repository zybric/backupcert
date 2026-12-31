#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CliUsageError,
  formatHelpText,
  KeygenOptions,
  parseCliArgs,
  VerifySigOptions,
} from './args.js';
import { AssertionValidationError } from './assertions.js';
import {
  DuplicateJsonKeyError,
  generateEd25519KeyPair,
  KeyError,
  loadPublicKey,
  MAX_REPORT_FILE_BYTES,
  parseJsonNoDuplicateKeys,
  readRegularFileUtf8,
  ReportFormatError,
  verifySignedReport,
} from './crypto.js';
import { DockerUnavailableError } from './docker.js';
import { UnsupportedBackupFormatError } from './format.js';
import { serializeSanitizedJson, stripUnsafeControlAndBidi } from './sanitize.js';
import { TOOL_NAME, TOOL_VERSION, VerifySigResult } from './types.js';
import { assertSafeOutputDirectory, runVerifyWorkflow } from './verify.js';

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

async function assertSafeKeyDestination(
  targetPath: string,
  label: string,
  force: boolean,
): Promise<void> {
  let stats: fs.Stats;
  try {
    stats = await fsp.lstat(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return;
    }
    throw err;
  }

  if (stats.isSymbolicLink()) {
    throw new KeyError(`Refusing to write ${label} through symbolic link: ${targetPath}`);
  }
  if (stats.isDirectory()) {
    throw new KeyError(`Target ${label} path is a directory: ${targetPath}`);
  }
  if (!force) {
    throw new KeyError(`${label} already exists at ${targetPath}. Pass --force to overwrite.`);
  }
}

const JSON_CAPABLE_COMMANDS = new Set(['verify', 'verify-sig']);

function hasJsonFlag(argv: string[]): boolean {
  const cmd = argv[0];
  if (!cmd || !JSON_CAPABLE_COMMANDS.has(cmd)) {
    return false;
  }
  for (let i = 1; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') {
      break;
    }
    if (token === '--json') {
      return true;
    }
  }
  return false;
}

export function extractErrorInfo(
  err: unknown,
  defaultType = 'Error',
): { message: string; errorType: string } {
  const safeDefaultType = stripUnsafeControlAndBidi(defaultType) || 'Error';
  if (err instanceof Error) {
    let rawMessage: unknown;
    let rawName: unknown;
    try {
      rawMessage = err.message;
    } catch {
      rawMessage = err;
    }
    try {
      rawName = err.name;
    } catch {
      rawName = undefined;
    }
    const safeName =
      rawName !== undefined && rawName !== null ? stripUnsafeControlAndBidi(rawName) : '';
    return {
      message: stripUnsafeControlAndBidi(rawMessage),
      errorType: safeName.length > 0 ? safeName : safeDefaultType,
    };
  }
  if (
    err !== null &&
    typeof err === 'object' &&
    !(err instanceof String) &&
    !Array.isArray(err) &&
    !Buffer.isBuffer(err) &&
    !ArrayBuffer.isView(err)
  ) {
    const rec = err as Record<string, unknown>;
    let hasOwnMessage = false;
    let rawMessage: unknown;
    try {
      hasOwnMessage = Object.hasOwn(rec, 'message');
      if (hasOwnMessage) {
        rawMessage = rec.message;
      }
    } catch {
      hasOwnMessage = false;
    }
    let rawName: unknown;
    try {
      if (Object.hasOwn(rec, 'name')) {
        rawName = rec.name;
      }
    } catch {
      rawName = undefined;
    }
    const safeName =
      rawName !== undefined && rawName !== null ? stripUnsafeControlAndBidi(rawName) : '';
    return {
      message: stripUnsafeControlAndBidi(
        hasOwnMessage && rawMessage !== undefined ? rawMessage : err,
      ),
      errorType: safeName.length > 0 ? safeName : safeDefaultType,
    };
  }
  return {
    message: stripUnsafeControlAndBidi(err),
    errorType: safeDefaultType,
  };
}

function emitPreflightError(
  io: CliIo,
  message: unknown,
  errorType: unknown,
  jsonMode: boolean,
): number {
  const safeMessage = stripUnsafeControlAndBidi(message);
  const safeErrorType = stripUnsafeControlAndBidi(errorType);
  if (jsonMode) {
    io.stdout(
      serializeSanitizedJson({
        status: 'ERROR',
        error: safeMessage,
        errorType: safeErrorType,
        exitCode: 2,
      }),
    );
  }
  io.stderr(`Error: ${safeMessage}`);
  return 2;
}

async function writeFileNoFollowExclusive(
  filePath: string,
  content: string,
  mode: number,
): Promise<void> {
  const openFlags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);
  const fh = await fsp.open(filePath, openFlags, mode);
  try {
    await fh.writeFile(content, { encoding: 'utf8' });
  } catch (err) {
    await fh.close().catch(() => undefined);
    await fsp.unlink(filePath).catch(() => undefined);
    throw err;
  }
  await fh.close();
}

async function writeKeyFileAtomically(
  targetPath: string,
  content: string,
  mode: number,
  label: string,
  force: boolean,
): Promise<void> {
  const parentDir = path.dirname(targetPath);
  await assertSafeOutputDirectory(parentDir, { mustExist: true });

  if (!force) {
    try {
      await writeFileNoFollowExclusive(targetPath, content, mode);
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
        throw new KeyError(`${label} already exists at ${targetPath}. Pass --force to overwrite.`);
      }
      throw err;
    }
  }

  const tmpPath = path.join(
    parentDir,
    `.${path.basename(targetPath)}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`,
  );
  await writeFileNoFollowExclusive(tmpPath, content, mode);
  try {
    // Re-check directory hierarchy and destination immediately before atomic rename
    await assertSafeOutputDirectory(parentDir, { mustExist: true });
    await assertSafeKeyDestination(targetPath, label, true);
    await fsp.rename(tmpPath, targetPath);
  } catch (err) {
    await fsp.unlink(tmpPath).catch(() => undefined);
    throw err;
  }
}

async function handleKeygen(options: KeygenOptions, io: CliIo): Promise<number> {
  const outDirAbs = await assertSafeOutputDirectory(options.outDir);

  const privateKeyPath = path.join(outDirAbs, `${options.name}.key`);
  const publicKeyPath = path.join(outDirAbs, `${options.name}.pub`);

  await assertSafeKeyDestination(privateKeyPath, 'Private key', options.force);
  await assertSafeKeyDestination(publicKeyPath, 'Public key', options.force);

  await fsp.mkdir(outDirAbs, { recursive: true });
  await assertSafeOutputDirectory(outDirAbs, { mustExist: true });

  const pair = generateEd25519KeyPair();

  // Write private key atomically with strict 0o600 permissions; never print private key material
  await writeKeyFileAtomically(privateKeyPath, pair.privateKeyPem, 0o600, 'Private key', options.force);
  try {
    await writeKeyFileAtomically(publicKeyPath, pair.publicKeyPem, 0o644, 'Public key', options.force);
  } catch (err) {
    if (!options.force) {
      await fsp.unlink(privateKeyPath).catch(() => undefined);
    }
    throw err;
  }

  io.stdout(`Generated Ed25519 keypair:`);
  io.stdout(`  Private key: ${stripUnsafeControlAndBidi(privateKeyPath)} (mode 0600)`);
  io.stdout(`  Public key:  ${stripUnsafeControlAndBidi(publicKeyPath)} (mode 0644)`);
  io.stdout(
    `  Public key SHA-256 fingerprint: ${stripUnsafeControlAndBidi(pair.publicKeyFingerprintSha256)}`,
  );
  return 0;
}

async function handleVerifySig(options: VerifySigOptions, io: CliIo): Promise<number> {
  let rawJson: string;
  try {
    rawJson = await readRegularFileUtf8(path.resolve(options.reportPath), MAX_REPORT_FILE_BYTES);
  } catch (err) {
    const { message, errorType } = extractErrorInfo(err, 'Error');
    return emitPreflightError(
      io,
      `Failed to read report file "${stripUnsafeControlAndBidi(options.reportPath)}": ${message}`,
      errorType,
      options.json,
    );
  }

  let parsed: unknown;
  try {
    parsed = parseJsonNoDuplicateKeys(rawJson);
  } catch (err) {
    if (err instanceof DuplicateJsonKeyError) {
      const safeErrMessage = stripUnsafeControlAndBidi(err.message);
      const invalidResult: VerifySigResult = {
        valid: false,
        usedPinnedKey: options.pubkeyPath !== null,
        warning: null,
        errors: [safeErrMessage],
        payloadSha256: null,
        publicKeyFingerprintSha256: null,
        keyMode: null,
        status: null,
        drillId: null,
      };
      if (options.json) {
        io.stdout(serializeSanitizedJson(invalidResult));
      } else {
        io.stderr('Signature INVALID:');
        io.stderr(`  - ${safeErrMessage}`);
      }
      return 1;
    }
    const { message, errorType } = extractErrorInfo(err, 'SyntaxError');
    return emitPreflightError(
      io,
      `Report file "${stripUnsafeControlAndBidi(options.reportPath)}" is not valid JSON: ${message}`,
      errorType,
      options.json,
    );
  }

  let pinnedPublicKeyPem: string | undefined;
  if (options.pubkeyPath !== null) {
    const loadedPub = await loadPublicKey(options.pubkeyPath);
    pinnedPublicKeyPem = loadedPub.publicKeyPem;
  }

  const result = verifySignedReport(parsed, pinnedPublicKeyPem);

  if (options.json) {
    io.stdout(
      serializeSanitizedJson({
        valid: result.valid,
        usedPinnedKey: result.usedPinnedKey,
        warning: result.warning !== null ? stripUnsafeControlAndBidi(result.warning) : null,
        errors: result.errors.map((err) => stripUnsafeControlAndBidi(err)),
        payloadSha256:
          result.payloadSha256 !== null ? stripUnsafeControlAndBidi(result.payloadSha256) : null,
        publicKeyFingerprintSha256:
          result.publicKeyFingerprintSha256 !== null
            ? stripUnsafeControlAndBidi(result.publicKeyFingerprintSha256)
            : null,
        keyMode: result.keyMode !== null ? stripUnsafeControlAndBidi(result.keyMode) : null,
        status: result.status !== null ? stripUnsafeControlAndBidi(result.status) : null,
        drillId: result.drillId !== null ? stripUnsafeControlAndBidi(result.drillId) : null,
      }),
    );
    return result.valid ? 0 : 1;
  }

  if (result.valid) {
    const safeDrillId =
      result.drillId !== null ? stripUnsafeControlAndBidi(result.drillId) : 'unknown';
    const safeStatus =
      result.status !== null ? stripUnsafeControlAndBidi(result.status) : 'unknown';
    const safeKeyMode =
      result.keyMode !== null ? stripUnsafeControlAndBidi(result.keyMode) : 'unknown';
    const safeFingerprint =
      result.publicKeyFingerprintSha256 !== null
        ? stripUnsafeControlAndBidi(result.publicKeyFingerprintSha256)
        : 'unknown';
    const safePayloadSha =
      result.payloadSha256 !== null ? stripUnsafeControlAndBidi(result.payloadSha256) : 'unknown';
    io.stdout(`Signature VALID (Ed25519)`);
    io.stdout(`  Drill ID:               ${safeDrillId}`);
    io.stdout(`  Report status:          ${safeStatus}`);
    io.stdout(`  Key mode:               ${safeKeyMode}`);
    io.stdout(`  Public key fingerprint: ${safeFingerprint}`);
    io.stdout(`  Payload SHA-256:        ${safePayloadSha}`);
    if (result.warning) {
      io.stderr(`Warning: ${stripUnsafeControlAndBidi(result.warning)}`);
    }
    return 0;
  }

  io.stderr(`Signature INVALID:`);
  for (const err of result.errors) {
    io.stderr(`  - ${stripUnsafeControlAndBidi(err)}`);
  }
  return 1;
}

export async function runCli(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  try {
    const parsed = parseCliArgs(argv);

    switch (parsed.command) {
      case 'help':
        io.stdout(formatHelpText(parsed.topic));
        return 0;

      case 'version':
        io.stdout(`${TOOL_NAME} ${TOOL_VERSION}`);
        return 0;

      case 'keygen':
        return await handleKeygen(parsed, io);

      case 'verify-sig':
        return await handleVerifySig(parsed, io);

      case 'verify': {
        const result = await runVerifyWorkflow(parsed, {
          onWarning: (warning) => {
            io.stderr(`Warning: ${stripUnsafeControlAndBidi(warning)}`);
          },
        });
        const { report, signature } = result.envelope;
        const safeOutputFiles = {
          reportJsonPath: stripUnsafeControlAndBidi(result.outputFiles.reportJsonPath),
          reportMdPath: stripUnsafeControlAndBidi(result.outputFiles.reportMdPath),
          reportHtmlPath: stripUnsafeControlAndBidi(result.outputFiles.reportHtmlPath),
          ephemeralPubKeyPath:
            result.outputFiles.ephemeralPubKeyPath !== null
              ? stripUnsafeControlAndBidi(result.outputFiles.ephemeralPubKeyPath)
              : null,
        };

        if (parsed.json) {
          io.stdout(
            serializeSanitizedJson({
              status: stripUnsafeControlAndBidi(report.status),
              drillId: stripUnsafeControlAndBidi(report.drillId),
              timestampUtc: stripUnsafeControlAndBidi(report.timestampUtc),
              label: report.label !== null ? stripUnsafeControlAndBidi(report.label) : null,
              rtoMs: report.timing.rtoMs,
              rtoTargetMs: report.timing.rtoTargetMs,
              rtoWithinTarget: report.timing.rtoWithinTarget,
              tableCount: report.inventory.tableCount,
              emptyTableCount: report.inventory.emptyTableCount ?? 0,
              totalRows: report.inventory.totalRows,
              extensionCount: report.inventory.extensions?.length ?? 0,
              restoreTool:
                report.restore.tool !== undefined && report.restore.tool !== null
                  ? stripUnsafeControlAndBidi(report.restore.tool)
                  : null,
              restoreFlags: (report.restore.flags ?? []).map((f) => stripUnsafeControlAndBidi(f)),
              diagnosticCodes: (report.restore.diagnostics ?? []).map((d) =>
                stripUnsafeControlAndBidi(d.code),
              ),
              assertionsPassed: report.assertions.filter((a) => a.passed).length,
              assertionsTotal: report.assertions.length,
              containerDestroyed: report.environment.containerDestroyed,
              payloadSha256: stripUnsafeControlAndBidi(signature.payloadSha256),
              publicKeyFingerprintSha256: stripUnsafeControlAndBidi(
                signature.publicKeyFingerprintSha256,
              ),
              keyMode: stripUnsafeControlAndBidi(signature.keyMode),
              outputFiles: safeOutputFiles,
            }),
          );
          return result.exitCode;
        }

        const restoreCmdDisplay = report.restore.tool
          ? stripUnsafeControlAndBidi(
              `${report.restore.tool}${report.restore.flags && report.restore.flags.length > 0 ? ` ${report.restore.flags.join(' ')}` : ''}`,
            )
          : 'unknown';
        io.stdout(`BackupCert Verification ${stripUnsafeControlAndBidi(report.status)}`);
        io.stdout(`  Drill ID:            ${stripUnsafeControlAndBidi(report.drillId)}`);
        io.stdout(`  Backup SHA-256:      ${stripUnsafeControlAndBidi(report.backup.sha256)}`);
        io.stdout(
          `  Format:              ${stripUnsafeControlAndBidi(report.backup.formatUsed)} (detected: ${stripUnsafeControlAndBidi(report.backup.detectedFormat)})`,
        );
        io.stdout(`  Restore command:     ${restoreCmdDisplay}`);
        io.stdout(`  Measured RTO:        ${stripUnsafeControlAndBidi(report.timing.rtoMs)} ms`);
        if (report.timing.rtoTargetMs !== null) {
          io.stdout(
            `  RTO Target:          ${stripUnsafeControlAndBidi(report.timing.rtoTargetMs)} ms (${report.timing.rtoWithinTarget ? 'PASS' : 'FAIL'})`,
          );
        }
        io.stdout(
          `  Inventory:           ${stripUnsafeControlAndBidi(report.inventory.tableCount)} tables (${stripUnsafeControlAndBidi(report.inventory.emptyTableCount ?? 0)} empty), ${stripUnsafeControlAndBidi(report.inventory.totalRows)} rows, ${stripUnsafeControlAndBidi(report.inventory.extensions?.length ?? 0)} extensions`,
        );
        if (report.restore.diagnostics && report.restore.diagnostics.length > 0) {
          io.stdout(
            `  Diagnostics:         ${report.restore.diagnostics.map((d) => stripUnsafeControlAndBidi(d.code)).join(', ')}`,
          );
        }
        io.stdout(
          `  Assertions:          ${report.assertions.filter((a) => a.passed).length}/${report.assertions.length} passed`,
        );
        io.stdout(
          `  Container destroyed: ${stripUnsafeControlAndBidi(report.environment.containerDestroyed)}`,
        );
        io.stdout(`  Key mode:            ${stripUnsafeControlAndBidi(signature.keyMode)}`);
        io.stdout(`  Evidence written to:`);
        io.stdout(`    - ${safeOutputFiles.reportJsonPath}`);
        io.stdout(`    - ${safeOutputFiles.reportMdPath}`);
        io.stdout(`    - ${safeOutputFiles.reportHtmlPath}`);
        if (safeOutputFiles.ephemeralPubKeyPath) {
          io.stdout(`    - ${safeOutputFiles.ephemeralPubKeyPath}`);
        }
        return result.exitCode;
      }
    }
  } catch (err) {
    const jsonMode = hasJsonFlag(argv);
    if (
      err instanceof CliUsageError ||
      err instanceof AssertionValidationError ||
      err instanceof DockerUnavailableError ||
      err instanceof KeyError ||
      err instanceof ReportFormatError ||
      err instanceof UnsupportedBackupFormatError
    ) {
      return emitPreflightError(io, err.message, err.name, jsonMode);
    }

    if (err !== null && typeof err === 'object') {
      const nodeErr = err as NodeJS.ErrnoException;
      if (nodeErr.code === 'ENOENT' || nodeErr.code === 'EACCES' || nodeErr.code === 'EISDIR') {
        const { message } = extractErrorInfo(err, nodeErr.code);
        return emitPreflightError(io, message, nodeErr.code, jsonMode);
      }
    }

    const { message, errorType } = extractErrorInfo(err, 'Error');
    return emitPreflightError(io, message, errorType, jsonMode);
  }
}

function isDirectCliInvocation(): boolean {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  }
}

if (isDirectCliInvocation()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  });
}
