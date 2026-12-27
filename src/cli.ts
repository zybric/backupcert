#!/usr/bin/env node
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
  generateEd25519KeyPair,
  KeyError,
  loadPublicKey,
  ReportFormatError,
  verifySignedReport,
} from './crypto.js';
import { DockerUnavailableError } from './docker.js';
import { TOOL_NAME, TOOL_VERSION } from './types.js';
import { runVerifyWorkflow } from './verify.js';

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fsp.access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function handleKeygen(options: KeygenOptions, io: CliIo): Promise<number> {
  const outDirAbs = path.resolve(options.outDir);
  await fsp.mkdir(outDirAbs, { recursive: true });

  const privateKeyPath = path.join(outDirAbs, `${options.name}.key`);
  const publicKeyPath = path.join(outDirAbs, `${options.name}.pub`);

  if (!options.force) {
    if (await fileExists(privateKeyPath)) {
      io.stderr(`Error: Private key already exists at ${privateKeyPath}. Pass --force to overwrite.`);
      return 2;
    }
    if (await fileExists(publicKeyPath)) {
      io.stderr(`Error: Public key already exists at ${publicKeyPath}. Pass --force to overwrite.`);
      return 2;
    }
  }

  const pair = generateEd25519KeyPair();

  // Write private key with strict 0o600 permissions; never print private key material
  await fsp.writeFile(privateKeyPath, pair.privateKeyPem, { mode: 0o600 });
  await fsp.chmod(privateKeyPath, 0o600);
  await fsp.writeFile(publicKeyPath, pair.publicKeyPem, { mode: 0o644 });

  io.stdout(`Generated Ed25519 keypair:`);
  io.stdout(`  Private key: ${privateKeyPath} (mode 0600)`);
  io.stdout(`  Public key:  ${publicKeyPath} (mode 0644)`);
  io.stdout(`  Public key SHA-256 fingerprint: ${pair.publicKeyFingerprintSha256}`);
  return 0;
}

async function handleVerifySig(options: VerifySigOptions, io: CliIo): Promise<number> {
  let rawJson: string;
  try {
    rawJson = await fsp.readFile(path.resolve(options.reportPath), 'utf8');
  } catch (err) {
    io.stderr(`Error: Failed to read report file "${options.reportPath}": ${(err as Error).message}`);
    return 2;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    io.stderr(`Error: Report file "${options.reportPath}" is not valid JSON: ${(err as Error).message}`);
    return 2;
  }

  let pinnedPublicKeyPem: string | undefined;
  if (options.pubkeyPath) {
    const loadedPub = await loadPublicKey(options.pubkeyPath);
    pinnedPublicKeyPem = loadedPub.publicKeyPem;
  }

  const result = verifySignedReport(parsed, pinnedPublicKeyPem);

  if (options.json) {
    io.stdout(JSON.stringify(result));
    return result.valid ? 0 : 1;
  }

  if (result.valid) {
    io.stdout(`Signature VALID (Ed25519)`);
    io.stdout(`  Drill ID:               ${result.drillId ?? 'unknown'}`);
    io.stdout(`  Report status:          ${result.status ?? 'unknown'}`);
    io.stdout(`  Key mode:               ${result.keyMode ?? 'unknown'}`);
    io.stdout(`  Public key fingerprint: ${result.publicKeyFingerprintSha256 ?? 'unknown'}`);
    io.stdout(`  Payload SHA-256:        ${result.payloadSha256 ?? 'unknown'}`);
    if (result.warning) {
      io.stderr(`Warning: ${result.warning}`);
    }
    return 0;
  }

  io.stderr(`Signature INVALID:`);
  for (const err of result.errors) {
    io.stderr(`  - ${err}`);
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
        const result = await runVerifyWorkflow(parsed);
        const { report, signature } = result.envelope;

        if (parsed.json) {
          io.stdout(
            JSON.stringify({
              status: report.status,
              drillId: report.drillId,
              timestampUtc: report.timestampUtc,
              label: report.label,
              rtoMs: report.timing.rtoMs,
              rtoTargetMs: report.timing.rtoTargetMs,
              rtoWithinTarget: report.timing.rtoWithinTarget,
              tableCount: report.inventory.tableCount,
              totalRows: report.inventory.totalRows,
              assertionsPassed: report.assertions.filter((a) => a.passed).length,
              assertionsTotal: report.assertions.length,
              containerDestroyed: report.environment.containerDestroyed,
              payloadSha256: signature.payloadSha256,
              publicKeyFingerprintSha256: signature.publicKeyFingerprintSha256,
              keyMode: signature.keyMode,
              outputFiles: result.outputFiles,
            }),
          );
          return result.exitCode;
        }

        io.stdout(`BackupCert Verification ${report.status}`);
        io.stdout(`  Drill ID:            ${report.drillId}`);
        io.stdout(`  Backup SHA-256:      ${report.backup.sha256}`);
        io.stdout(`  Format:              ${report.backup.formatUsed} (detected: ${report.backup.detectedFormat})`);
        io.stdout(`  Measured RTO:        ${report.timing.rtoMs} ms`);
        if (report.timing.rtoTargetMs !== null) {
          io.stdout(
            `  RTO Target:          ${report.timing.rtoTargetMs} ms (${report.timing.rtoWithinTarget ? 'PASS' : 'FAIL'})`,
          );
        }
        io.stdout(
          `  Inventory:           ${report.inventory.tableCount} tables, ${report.inventory.totalRows} rows`,
        );
        io.stdout(
          `  Assertions:          ${report.assertions.filter((a) => a.passed).length}/${report.assertions.length} passed`,
        );
        io.stdout(`  Container destroyed: ${report.environment.containerDestroyed}`);
        io.stdout(`  Key mode:            ${signature.keyMode}`);
        io.stdout(`  Evidence written to:`);
        io.stdout(`    - ${result.outputFiles.reportJsonPath}`);
        io.stdout(`    - ${result.outputFiles.reportMdPath}`);
        io.stdout(`    - ${result.outputFiles.reportHtmlPath}`);
        if (result.outputFiles.ephemeralPubKeyPath) {
          io.stdout(`    - ${result.outputFiles.ephemeralPubKeyPath}`);
        }
        return result.exitCode;
      }
    }
  } catch (err) {
    if (
      err instanceof CliUsageError ||
      err instanceof AssertionValidationError ||
      err instanceof DockerUnavailableError ||
      err instanceof KeyError ||
      err instanceof ReportFormatError
    ) {
      io.stderr(`Error: ${err.message}`);
      return 2;
    }

    const nodeErr = err as NodeJS.ErrnoException;
    if (nodeErr.code === 'ENOENT' || nodeErr.code === 'EACCES' || nodeErr.code === 'EISDIR') {
      io.stderr(`Error: ${nodeErr.message}`);
      return 2;
    }

    io.stderr(`Error: ${(err as Error).message}`);
    return 2;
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
