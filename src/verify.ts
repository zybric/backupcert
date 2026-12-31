import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { VerifyOptions } from './args.js';
import { evaluateRowAssertion, evaluateRtoTarget, RowAssertionInventoryEntry } from './assertions.js';
import {
  generateEd25519KeyPair,
  loadPrivateKey,
  signReport,
} from './crypto.js';
import {
  buildRestoreInvocationSpec,
  checkDockerAvailable,
  destroyContainer,
  destroyContainerSync,
  EphemeralContainer,
  generateContainerName,
  getNonAlpineImageWarning,
  inspectRestoredExtensions,
  inspectRestoredInventory,
  queryPostgresVersion,
  remainingTimeoutMs,
  restoreBackupIntoContainer,
  RestoredTableInventoryEntry,
  runReadOnlySqlAssertion,
  setupReadOnlyAssertionRole,
  startEphemeralPostgres,
  waitForPostgresReady,
} from './docker.js';
import { resolveBackupFormatFromHandle } from './format.js';
import { renderHtmlReport, renderMarkdownReport } from './renderers.js';
import { stripUnsafeControlAndBidi } from './sanitize.js';
import {
  AssertionResult,
  BackupCertReport,
  BackupFormat,
  ExtensionInventoryEntry,
  RestoreFailureDiagnostic,
  RestoreTool,
  SignedReportEnvelope,
  SigningKeyMode,
  TableInventoryEntry,
  TOOL_NAME,
  TOOL_VERSION,
} from './types.js';

export interface ReportBuildInput {
  drillId?: string;
  timestampUtc?: string;
  label: string | null;
  frameworks: string[];
  backup: {
    fileName: string;
    sizeBytes: number;
    sha256: string;
    detectedFormat: BackupFormat;
    formatUsed: BackupFormat;
  };
  environment: {
    pgImage: string;
    postgresVersion: string | null;
    containerDestroyed: boolean;
    keepContainer: boolean;
  };
  timing: {
    bootDurationMs: number;
    restoreDurationMs: number;
    verificationDurationMs: number;
    rtoMs: number;
    rtoTargetSeconds: number | null;
  };
  restore: {
    success: boolean;
    exitCode: number | null;
    errorSummary: string | null;
    tool?: RestoreTool;
    flags?: string[];
    exitOnError?: boolean;
    noOwner?: boolean;
    noPrivileges?: boolean;
    diagnostics?: RestoreFailureDiagnostic[];
  };
  tables: ReadonlyArray<RowAssertionInventoryEntry>;
  extensions?: ExtensionInventoryEntry[];
  assertions: AssertionResult[];
  signing: {
    privateKey: crypto.KeyObject;
    keyMode: SigningKeyMode;
    publicKeyFingerprintSha256: string;
  };
}

export function buildAndSignVerificationReport(input: ReportBuildInput): SignedReportEnvelope {
  const { rtoTargetMs, rtoWithinTarget } = evaluateRtoTarget(
    input.timing.rtoMs,
    input.timing.rtoTargetSeconds,
  );

  const assertions: AssertionResult[] = [...input.assertions];
  if (rtoTargetMs !== null && rtoWithinTarget !== null) {
    assertions.push({
      type: 'rto',
      name: 'rto_target_seconds',
      passed: rtoWithinTarget,
      expected: `<= ${rtoTargetMs} ms`,
      actual: input.timing.rtoMs,
      detail: rtoWithinTarget
        ? `Measured RTO ${input.timing.rtoMs} ms is within target ${rtoTargetMs} ms`
        : `Measured RTO ${input.timing.rtoMs} ms exceeded target ${rtoTargetMs} ms`,
    });
  }

  const uniqueSchemas = new Set(input.tables.map((t) => t.rawSchema ?? t.schema));
  const sanitizedTables: TableInventoryEntry[] = input.tables.map((t) => ({
    schema: stripUnsafeControlAndBidi(t.schema),
    table: stripUnsafeControlAndBidi(t.table),
    columnCount: t.columnCount,
    rowCount: t.rowCount,
  }));
  const sanitizedExtensions: ExtensionInventoryEntry[] = input.extensions
    ? input.extensions.map((ext) => ({
        name: stripUnsafeControlAndBidi(ext.name),
        version: stripUnsafeControlAndBidi(ext.version),
        schema:
          ext.schema !== null && ext.schema !== undefined
            ? stripUnsafeControlAndBidi(ext.schema)
            : null,
      }))
    : [];
  const sanitizedAssertions: AssertionResult[] = assertions.map((a) => ({
    type: a.type,
    name: stripUnsafeControlAndBidi(a.name),
    passed: a.passed,
    expected: stripUnsafeControlAndBidi(a.expected),
    actual:
      a.actual === null || typeof a.actual === 'number'
        ? a.actual
        : stripUnsafeControlAndBidi(a.actual),
    detail: stripUnsafeControlAndBidi(a.detail),
  }));
  const emptyTableCount = sanitizedTables.filter((t) => t.rowCount === 0).length;
  let totalRows = 0;
  for (const t of sanitizedTables) {
    if (!Number.isSafeInteger(t.rowCount) || t.rowCount < 0) {
      throw new RangeError(`Invalid rowCount for table ${t.schema}.${t.table}: ${t.rowCount}`);
    }
    if (totalRows > Number.MAX_SAFE_INTEGER - t.rowCount) {
      throw new RangeError('Total restored row count exceeds Number.MAX_SAFE_INTEGER');
    }
    totalRows += t.rowCount;
  }
  const defaultSpec = buildRestoreInvocationSpec(input.backup.formatUsed);

  const allAssertionsPassed = sanitizedAssertions.every((a) => a.passed);
  const rtoPassed = rtoWithinTarget === null ? true : rtoWithinTarget;
  const status: 'PASS' | 'FAIL' =
    input.restore.success &&
    input.restore.exitCode === 0 &&
    allAssertionsPassed &&
    rtoPassed
      ? 'PASS'
      : 'FAIL';

  const report: BackupCertReport = {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    drillId: stripUnsafeControlAndBidi(input.drillId ?? crypto.randomUUID()),
    timestampUtc: stripUnsafeControlAndBidi(input.timestampUtc ?? new Date().toISOString()),
    label:
      input.label !== null && input.label !== undefined
        ? stripUnsafeControlAndBidi(input.label)
        : null,
    status,
    frameworks: input.frameworks.map((fw) => stripUnsafeControlAndBidi(fw)),
    backup: {
      fileName: stripUnsafeControlAndBidi(input.backup.fileName),
      sizeBytes: input.backup.sizeBytes,
      sha256: stripUnsafeControlAndBidi(input.backup.sha256),
      detectedFormat: input.backup.detectedFormat,
      formatUsed: input.backup.formatUsed,
    },
    environment: {
      pgImage: stripUnsafeControlAndBidi(input.environment.pgImage),
      postgresVersion:
        input.environment.postgresVersion !== null &&
        input.environment.postgresVersion !== undefined
          ? stripUnsafeControlAndBidi(input.environment.postgresVersion)
          : null,
      networkMode: 'none',
      containerDestroyed: input.environment.containerDestroyed,
      keepContainer: input.environment.keepContainer,
    },
    timing: {
      bootDurationMs: input.timing.bootDurationMs,
      restoreDurationMs: input.timing.restoreDurationMs,
      verificationDurationMs: input.timing.verificationDurationMs,
      rtoMs: input.timing.rtoMs,
      rtoTargetMs,
      rtoWithinTarget,
    },
    restore: {
      success: input.restore.success,
      exitCode: input.restore.exitCode,
      errorSummary:
        input.restore.errorSummary !== null && input.restore.errorSummary !== undefined
          ? stripUnsafeControlAndBidi(input.restore.errorSummary, { preserveNewlines: true })
          : null,
      tool: input.restore.tool ?? defaultSpec.tool,
      flags: (input.restore.flags ?? defaultSpec.flags).map((f) => stripUnsafeControlAndBidi(f)),
      exitOnError: input.restore.exitOnError ?? defaultSpec.exitOnError,
      noOwner: input.restore.noOwner ?? defaultSpec.noOwner,
      noPrivileges: input.restore.noPrivileges ?? defaultSpec.noPrivileges,
      diagnostics: input.restore.diagnostics
        ? input.restore.diagnostics.map((d) => ({
            code: d.code,
            hint: stripUnsafeControlAndBidi(d.hint),
          }))
        : [],
    },
    inventory: {
      schemaCount: uniqueSchemas.size,
      tableCount: sanitizedTables.length,
      emptyTableCount,
      totalRows,
      tables: sanitizedTables,
      extensions: sanitizedExtensions,
    },
    assertions: sanitizedAssertions,
    signing: {
      keyMode: input.signing.keyMode,
      algorithm: 'Ed25519',
      publicKeyFingerprintSha256: input.signing.publicKeyFingerprintSha256,
    },
  };

  return signReport(report, input.signing.privateKey, input.signing.keyMode);
}

export interface ContainerLifecycleDeps {
  generateName: () => string;
  startContainer: (containerName: string) => Promise<EphemeralContainer>;
  destroyAsync: (containerRef: string) => Promise<boolean>;
  destroySync: (containerRef: string) => void;
  onSignalExit?: (code: number) => void;
}

/**
 * Manages an ephemeral container with pre-generated containerName so startup timeouts
 * or SIGINT/SIGTERM during `docker run` always attempt cleanup and never report a
 * false `containerDestroyed: true`.
 */
export async function withEphemeralContainer<T>(
  keepContainer: boolean,
  deps: ContainerLifecycleDeps,
  work: (container: EphemeralContainer) => Promise<T>,
): Promise<{ result: T; containerDestroyed: boolean }> {
  const containerName = deps.generateName();
  let container: EphemeralContainer | null = null;
  let launchInitiated = false;
  let containerDestroyed = false;

  const handleTerminationSignal = (signal: NodeJS.Signals) => {
    if (launchInitiated && !keepContainer) {
      deps.destroySync(container?.containerId ?? containerName);
    }
    const exitCode = signal === 'SIGINT' ? 130 : 143;
    if (deps.onSignalExit) {
      deps.onSignalExit(exitCode);
    } else {
      process.exit(exitCode);
    }
  };

  process.on('SIGINT', handleTerminationSignal);
  process.on('SIGTERM', handleTerminationSignal);

  let result!: T;
  let workError: unknown = null;
  let hasError = false;

  try {
    launchInitiated = true;
    container = await deps.startContainer(containerName);
    result = await work(container);
  } catch (err) {
    workError = err;
    hasError = true;
  } finally {
    process.off('SIGINT', handleTerminationSignal);
    process.off('SIGTERM', handleTerminationSignal);

    if (launchInitiated && !keepContainer) {
      containerDestroyed = await deps.destroyAsync(container?.containerId ?? containerName);
    } else if (!launchInitiated) {
      containerDestroyed = true;
    }
  }

  if (hasError) {
    throw workError;
  }

  return { result, containerDestroyed };
}

export interface VerifyWorkflowResult {
  envelope: SignedReportEnvelope;
  outputFiles: {
    reportJsonPath: string;
    reportMdPath: string;
    reportHtmlPath: string;
    ephemeralPubKeyPath: string | null;
  };
  exitCode: 0 | 1;
}

const DARWIN_SYSTEM_ROOT_SYMLINKS = new Map<string, string>([
  ['/tmp', '/private/tmp'],
  ['/var', '/private/var'],
  ['/etc', '/private/etc'],
]);

async function isAllowedSystemRootSymlink(segmentPath: string, depth: number): Promise<boolean> {
  if (process.platform !== 'darwin' || depth !== 0) {
    return false;
  }
  const expectedReal = DARWIN_SYSTEM_ROOT_SYMLINKS.get(segmentPath);
  if (!expectedReal) {
    return false;
  }
  try {
    return (await fsp.realpath(segmentPath)) === expectedReal;
  } catch {
    return false;
  }
}

function normalizeExpectedRealPath(absPath: string): string {
  if (process.platform !== 'darwin') {
    return absPath;
  }
  for (const [linkPrefix, realPrefix] of DARWIN_SYSTEM_ROOT_SYMLINKS) {
    if (absPath === linkPrefix) {
      return realPrefix;
    }
    if (absPath.startsWith(`${linkPrefix}/`)) {
      return `${realPrefix}${absPath.slice(linkPrefix.length)}`;
    }
  }
  return absPath;
}

/**
 * Verifies that `outDir` and every existing ancestor component along its resolved path
 * are real directories and not symbolic links (while allowing macOS OS-level root
 * symlinks `/tmp -> /private/tmp`, `/var -> /private/var`, and `/etc -> /private/etc`).
 * When the directory exists (or `mustExist` is true), also confirms `realpath(outDir)`
 * matches the expected non-symlinked canonical path to mitigate TOCTOU races.
 */
export async function assertSafeOutputDirectory(
  outDir: string,
  options?: { mustExist?: boolean },
): Promise<string> {
  if (outDir.trim().length === 0) {
    throw new Error('Output directory path must not be empty');
  }
  const outDirAbs = path.resolve(outDir);
  const parsed = path.parse(outDirAbs);
  const root = parsed.root;
  const rel = outDirAbs.slice(root.length);
  const segments = rel.split(path.sep).filter((s) => s.length > 0);

  let current = root;
  let allExisted = true;

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] ?? '';
    current = path.join(current, seg);
    let stats: fs.Stats;
    try {
      stats = await fsp.lstat(current);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        allExisted = false;
        break;
      }
      if (code === 'ENOTDIR') {
        throw new Error(`Output directory path has a non-directory ancestor: ${current}`);
      }
      throw err;
    }

    if (stats.isSymbolicLink()) {
      if (await isAllowedSystemRootSymlink(current, i)) {
        continue;
      }
      throw new Error(`Refusing to use output directory through symbolic link: ${current}`);
    }

    if (!stats.isDirectory()) {
      throw new Error(`Output directory path is not a directory: ${current}`);
    }
  }

  if (options?.mustExist || allExisted) {
    let realOutDir: string;
    try {
      realOutDir = await fsp.realpath(outDirAbs);
    } catch (err) {
      if (!options?.mustExist && (err as NodeJS.ErrnoException).code === 'ENOENT') {
        return outDirAbs;
      }
      throw err;
    }
    const expectedReal = normalizeExpectedRealPath(outDirAbs);
    const samePath =
      process.platform === 'darwin' || process.platform === 'win32'
        ? realOutDir.toLowerCase() === expectedReal.toLowerCase()
        : realOutDir === expectedReal;
    if (!samePath) {
      throw new Error(`Refusing to use output directory through symbolic link: ${outDirAbs}`);
    }
  }

  return outDirAbs;
}

export async function assertSafeOutputDestination(
  targetPath: string,
  label: string,
): Promise<void> {
  let stats: fs.Stats;
  try {
    stats = await fsp.lstat(targetPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return;
    }
    if (code === 'ENOTDIR') {
      throw new Error(`Output directory path is not a directory for ${label}: ${targetPath}`);
    }
    throw err;
  }

  if (stats.isSymbolicLink()) {
    throw new Error(`Refusing to write ${label} through symbolic link: ${targetPath}`);
  }
  if (stats.isDirectory()) {
    throw new Error(`Target ${label} path is a directory: ${targetPath}`);
  }
}

export async function writeOutputFileSafely(
  targetPath: string,
  content: string,
  mode: number,
  label: string,
): Promise<void> {
  const parentDir = path.dirname(targetPath);
  await assertSafeOutputDirectory(parentDir, { mustExist: true });
  await assertSafeOutputDestination(targetPath, label);

  const tmpPath = path.join(
    parentDir,
    `.${path.basename(targetPath)}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`,
  );
  const openFlags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);

  const fh = await fsp.open(tmpPath, openFlags, mode);
  try {
    await fh.writeFile(content, { encoding: 'utf8' });
  } catch (err) {
    await fh.close().catch(() => undefined);
    await fsp.unlink(tmpPath).catch(() => undefined);
    throw err;
  }
  await fh.close();

  try {
    // Re-check directory hierarchy and destination immediately before atomic rename.
    await assertSafeOutputDirectory(parentDir, { mustExist: true });
    await assertSafeOutputDestination(targetPath, label);
    await fsp.rename(tmpPath, targetPath);
  } catch (err) {
    await fsp.unlink(tmpPath).catch(() => undefined);
    throw err;
  }
}

export interface VerifyWorkflowHooks {
  onWarning?: (message: string) => void;
}

export async function runVerifyWorkflow(
  options: VerifyOptions,
  hooks?: VerifyWorkflowHooks,
): Promise<VerifyWorkflowResult> {
  const backupAbsPath = path.resolve(options.backupFile);

  // 1. Verify target is a regular file without blocking on FIFOs/pipes, then open
  // ONCE with O_NONBLOCK and hold the FileHandle across format detection and
  // streaming restore so the SHA-256 digest is computed over the exact bytes restored
  // (closing the sha256File -> restoreBackupIntoContainer TOCTOU window).
  const preStats = await fsp.stat(backupAbsPath);
  if (!preStats.isFile()) {
    throw new Error(`Path is not a regular file: ${backupAbsPath}`);
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);
  const backupFh = await fsp.open(backupAbsPath, openFlags);

  try {
    const backupStats = await backupFh.stat();
    if (!backupStats.isFile()) {
      throw new Error(`Path is not a regular file: ${backupAbsPath}`);
    }
    if (backupStats.size === 0) {
      throw new Error(`Backup file is empty (0 bytes): ${backupAbsPath}`);
    }

    // 2. Detect / resolve backup format from the same opened FileHandle
    const { detectedFormat, formatUsed } = await resolveBackupFormatFromHandle(
      backupFh,
      backupAbsPath,
      options.format,
    );

    // 3. Prepare Ed25519 signing key before launching Docker
    let privateKey: crypto.KeyObject;
    let publicKeyPem: string;
    let publicKeyFingerprintSha256: string;
    let keyMode: SigningKeyMode;

    if (options.keyPath !== null) {
      const loaded = await loadPrivateKey(options.keyPath);
      privateKey = loaded.privateKey;
      publicKeyPem = loaded.publicKeyPem;
      publicKeyFingerprintSha256 = loaded.publicKeyFingerprintSha256;
      keyMode = 'provided';
    } else {
      const ephemeral = generateEd25519KeyPair();
      privateKey = ephemeral.privateKey;
      publicKeyPem = ephemeral.publicKeyPem;
      publicKeyFingerprintSha256 = ephemeral.publicKeyFingerprintSha256;
      keyMode = 'ephemeral';
    }

    // 4. Pre-flight check output directory hierarchy and target files for symlinks before launching Docker
    const outDirAbs = await assertSafeOutputDirectory(options.outDir);
    const reportJsonPath = path.join(outDirAbs, 'backupcert-report.json');
    const reportMdPath = path.join(outDirAbs, 'backupcert-report.md');
    const reportHtmlPath = path.join(outDirAbs, 'backupcert-report.html');
    const ephemeralPubKeyPath: string | null =
      keyMode === 'ephemeral' ? path.join(outDirAbs, 'backupcert.pub') : null;

    await assertSafeOutputDestination(reportJsonPath, 'JSON report');
    await assertSafeOutputDestination(reportMdPath, 'Markdown report');
    await assertSafeOutputDestination(reportHtmlPath, 'HTML report');
    if (ephemeralPubKeyPath) {
      await assertSafeOutputDestination(ephemeralPubKeyPath, 'Ephemeral public key');
    }

    // 5. Check Docker daemon availability
    await checkDockerAvailable();

    const nonAlpineWarning = getNonAlpineImageWarning(options.pgImage);
    if (nonAlpineWarning) {
      hooks?.onWarning?.(nonAlpineWarning);
    }

    // 6. Ensure output directory exists and re-verify non-symlink realpath
    await fsp.mkdir(outDirAbs, { recursive: true });
    await assertSafeOutputDirectory(outDirAbs, { mustExist: true });

    const totalTimeoutMs = options.timeoutSeconds * 1000;
    const rtoStart = performance.now();
    const deadlineMs = rtoStart + totalTimeoutMs;

    const { result: drillData, containerDestroyed } = await withEphemeralContainer(
      options.keepContainer,
      {
        generateName: generateContainerName,
        startContainer: (containerName) =>
          startEphemeralPostgres(
            options.pgImage,
            options.keepContainer,
            remainingTimeoutMs(deadlineMs),
            containerName,
          ),
        destroyAsync: destroyContainer,
        destroySync: destroyContainerSync,
      },
      async (container) => {
        const bootStart = performance.now();
        await waitForPostgresReady(container, deadlineMs);
        const bootDurationMs = Math.max(1, Math.round(performance.now() - bootStart));

        const restoreStart = performance.now();
        const restoreResult = await restoreBackupIntoContainer(
          container,
          backupFh,
          formatUsed,
          remainingTimeoutMs(deadlineMs),
        );
        const restoreDurationMs = Math.max(1, Math.round(performance.now() - restoreStart));

        const verifyStart = performance.now();
        const postgresVersion = await queryPostgresVersion(
          container,
          remainingTimeoutMs(deadlineMs),
        );

        let tables: RestoredTableInventoryEntry[] = [];
        let extensions: ExtensionInventoryEntry[] = [];
        const assertionResults: AssertionResult[] = [];

        if (restoreResult.success) {
          tables = await inspectRestoredInventory(container, deadlineMs);
          extensions = await inspectRestoredExtensions(
            container,
            remainingTimeoutMs(deadlineMs),
          );

          for (const rowSpec of options.rowAssertions) {
            assertionResults.push(evaluateRowAssertion(rowSpec, tables));
          }

          if (options.sqlAssertions.length > 0) {
            await setupReadOnlyAssertionRole(container, remainingTimeoutMs(deadlineMs));
            for (const sqlSpec of options.sqlAssertions) {
              const sqlRes = await runReadOnlySqlAssertion(
                container,
                sqlSpec,
                remainingTimeoutMs(deadlineMs),
              );
              assertionResults.push(sqlRes);
            }
          }
        } else {
          for (const rowSpec of options.rowAssertions) {
            assertionResults.push({
              type: 'rows',
              name: `${rowSpec.schema}.${rowSpec.table}${rowSpec.operator}${rowSpec.expectedCount}`,
              passed: false,
              expected: `${rowSpec.operator} ${rowSpec.expectedCount}`,
              actual: null,
              detail: 'Skipped because database restore failed',
            });
          }
          for (const sqlSpec of options.sqlAssertions) {
            assertionResults.push({
              type: 'sql',
              name: sqlSpec.name,
              passed: false,
              expected: 'truthy or non-zero first column',
              actual: null,
              detail: 'Skipped because database restore failed',
            });
          }
        }

        const verificationDurationMs = Math.max(1, Math.round(performance.now() - verifyStart));

        return {
          bootDurationMs,
          restoreDurationMs,
          verificationDurationMs,
          postgresVersion,
          restoreResult,
          tables,
          extensions,
          assertionResults,
        };
      },
    );

    const rtoMs = Math.max(1, Math.round(performance.now() - rtoStart));

    const envelope = buildAndSignVerificationReport({
      label: options.label,
      frameworks: options.frameworks,
      backup: {
        fileName: path.basename(backupAbsPath),
        sizeBytes: drillData.restoreResult.sizeBytes,
        sha256: drillData.restoreResult.sha256,
        detectedFormat,
        formatUsed,
      },
      environment: {
        pgImage: options.pgImage,
        postgresVersion: drillData.postgresVersion,
        containerDestroyed,
        keepContainer: options.keepContainer,
      },
      timing: {
        bootDurationMs: drillData.bootDurationMs,
        restoreDurationMs: drillData.restoreDurationMs,
        verificationDurationMs: drillData.verificationDurationMs,
        rtoMs,
        rtoTargetSeconds: options.rtoTargetSeconds,
      },
      restore: {
        success: drillData.restoreResult.success,
        exitCode: drillData.restoreResult.exitCode,
        errorSummary: drillData.restoreResult.errorSummary,
        tool: drillData.restoreResult.tool,
        flags: drillData.restoreResult.flags,
        exitOnError: drillData.restoreResult.exitOnError,
        noOwner: drillData.restoreResult.noOwner,
        noPrivileges: drillData.restoreResult.noPrivileges,
        diagnostics: drillData.restoreResult.diagnostics,
      },
      tables: drillData.tables,
      extensions: drillData.extensions,
      assertions: drillData.assertionResults,
      signing: {
        privateKey,
        keyMode,
        publicKeyFingerprintSha256,
      },
    });

    if (ephemeralPubKeyPath) {
      await writeOutputFileSafely(ephemeralPubKeyPath, publicKeyPem, 0o644, 'Ephemeral public key');
    }

    await Promise.all([
      writeOutputFileSafely(
        reportJsonPath,
        `${JSON.stringify(envelope, null, 2)}\n`,
        0o644,
        'JSON report',
      ),
      writeOutputFileSafely(reportMdPath, renderMarkdownReport(envelope), 0o644, 'Markdown report'),
      writeOutputFileSafely(reportHtmlPath, renderHtmlReport(envelope), 0o644, 'HTML report'),
    ]);

    return {
      envelope,
      outputFiles: {
        reportJsonPath,
        reportMdPath,
        reportHtmlPath,
        ephemeralPubKeyPath,
      },
      exitCode: envelope.report.status === 'PASS' ? 0 : 1,
    };
  } finally {
    await backupFh.close();
  }
}
