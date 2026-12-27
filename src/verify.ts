import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { VerifyOptions } from './args.js';
import { evaluateRowAssertion, evaluateRtoTarget } from './assertions.js';
import {
  generateEd25519KeyPair,
  loadPrivateKey,
  sha256File,
  signReport,
} from './crypto.js';
import {
  checkDockerAvailable,
  destroyContainer,
  destroyContainerSync,
  EphemeralContainer,
  inspectRestoredInventory,
  queryPostgresVersion,
  restoreBackupIntoContainer,
  runReadOnlySqlAssertion,
  startEphemeralPostgres,
  waitForPostgresReady,
} from './docker.js';
import { resolveBackupFormat } from './format.js';
import { renderHtmlReport, renderMarkdownReport } from './renderers.js';
import {
  AssertionResult,
  BackupCertReport,
  BackupFormat,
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
  };
  tables: TableInventoryEntry[];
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

  const uniqueSchemas = new Set(input.tables.map((t) => t.schema));
  const totalRows = input.tables.reduce((acc, t) => acc + t.rowCount, 0);

  const allAssertionsPassed = assertions.every((a) => a.passed);
  const rtoPassed = rtoWithinTarget === null ? true : rtoWithinTarget;
  const status: 'PASS' | 'FAIL' =
    input.restore.success && allAssertionsPassed && rtoPassed ? 'PASS' : 'FAIL';

  const report: BackupCertReport = {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
    },
    drillId: input.drillId ?? crypto.randomUUID(),
    timestampUtc: input.timestampUtc ?? new Date().toISOString(),
    label: input.label,
    status,
    frameworks: input.frameworks,
    backup: input.backup,
    environment: {
      pgImage: input.environment.pgImage,
      postgresVersion: input.environment.postgresVersion,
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
    restore: input.restore,
    inventory: {
      schemaCount: uniqueSchemas.size,
      tableCount: input.tables.length,
      totalRows,
      tables: input.tables,
    },
    assertions,
    signing: {
      keyMode: input.signing.keyMode,
      algorithm: 'Ed25519',
      publicKeyFingerprintSha256: input.signing.publicKeyFingerprintSha256,
    },
  };

  return signReport(report, input.signing.privateKey, input.signing.keyMode);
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

export async function runVerifyWorkflow(options: VerifyOptions): Promise<VerifyWorkflowResult> {
  const backupAbsPath = path.resolve(options.backupFile);

  // 1. Compute local SHA-256 & byte size
  const { sha256, sizeBytes } = await sha256File(backupAbsPath);

  // 2. Detect / resolve backup format
  const { detectedFormat, formatUsed } = await resolveBackupFormat(backupAbsPath, options.format);

  // 3. Prepare Ed25519 signing key before launching Docker
  let privateKey: crypto.KeyObject;
  let publicKeyPem: string;
  let publicKeyFingerprintSha256: string;
  let keyMode: SigningKeyMode;

  if (options.keyPath) {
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

  // 4. Check Docker daemon availability
  await checkDockerAvailable();

  // 5. Ensure output directory exists
  const outDirAbs = path.resolve(options.outDir);
  await fsp.mkdir(outDirAbs, { recursive: true });

  const totalTimeoutMs = options.timeoutSeconds * 1000;
  const rtoStart = performance.now();
  const deadlineMs = rtoStart + totalTimeoutMs;

  let container: EphemeralContainer | null = null;
  let containerDestroyed = false;
  let bootDurationMs = 0;
  let restoreDurationMs = 0;
  let verificationDurationMs = 0;
  let postgresVersion: string | null = null;
  let restoreResult: { success: boolean; exitCode: number | null; errorSummary: string | null } = {
    success: false,
    exitCode: null,
    errorSummary: null,
  };
  let tables: TableInventoryEntry[] = [];
  const assertionResults: AssertionResult[] = [];

  const handleTerminationSignal = (signal: NodeJS.Signals) => {
    if (container && !options.keepContainer) {
      destroyContainerSync(container.containerId);
    }
    process.exit(signal === 'SIGINT' ? 130 : 143);
  };

  process.on('SIGINT', handleTerminationSignal);
  process.on('SIGTERM', handleTerminationSignal);

  try {
    const bootStart = performance.now();
    container = await startEphemeralPostgres(
      options.pgImage,
      options.keepContainer,
      Math.max(1000, Math.round(deadlineMs - performance.now())),
    );
    await waitForPostgresReady(container, deadlineMs);
    bootDurationMs = Math.max(1, Math.round(performance.now() - bootStart));

    const restoreStart = performance.now();
    restoreResult = await restoreBackupIntoContainer(
      container,
      backupAbsPath,
      formatUsed,
      Math.max(1000, Math.round(deadlineMs - performance.now())),
    );
    restoreDurationMs = Math.max(1, Math.round(performance.now() - restoreStart));

    const verifyStart = performance.now();
    postgresVersion = await queryPostgresVersion(
      container,
      Math.max(1000, Math.round(deadlineMs - performance.now())),
    );

    if (restoreResult.success) {
      tables = await inspectRestoredInventory(
        container,
        Math.max(1000, Math.round(deadlineMs - performance.now())),
      );

      for (const rowSpec of options.rowAssertions) {
        assertionResults.push(evaluateRowAssertion(rowSpec, tables));
      }

      for (const sqlSpec of options.sqlAssertions) {
        const sqlRes = await runReadOnlySqlAssertion(
          container,
          sqlSpec,
          Math.max(1000, Math.round(deadlineMs - performance.now())),
        );
        assertionResults.push(sqlRes);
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

    verificationDurationMs = Math.max(1, Math.round(performance.now() - verifyStart));
  } finally {
    process.off('SIGINT', handleTerminationSignal);
    process.off('SIGTERM', handleTerminationSignal);

    if (container && !options.keepContainer) {
      containerDestroyed = await destroyContainer(container.containerId);
    } else if (!container) {
      containerDestroyed = true;
    }
  }

  const rtoMs = Math.max(1, Math.round(performance.now() - rtoStart));

  const envelope = buildAndSignVerificationReport({
    label: options.label,
    frameworks: options.frameworks,
    backup: {
      fileName: path.basename(backupAbsPath),
      sizeBytes,
      sha256,
      detectedFormat,
      formatUsed,
    },
    environment: {
      pgImage: options.pgImage,
      postgresVersion,
      containerDestroyed,
      keepContainer: options.keepContainer,
    },
    timing: {
      bootDurationMs,
      restoreDurationMs,
      verificationDurationMs,
      rtoMs,
      rtoTargetSeconds: options.rtoTargetSeconds,
    },
    restore: restoreResult,
    tables,
    assertions: assertionResults,
    signing: {
      privateKey,
      keyMode,
      publicKeyFingerprintSha256,
    },
  });

  const reportJsonPath = path.join(outDirAbs, 'backupcert-report.json');
  const reportMdPath = path.join(outDirAbs, 'backupcert-report.md');
  const reportHtmlPath = path.join(outDirAbs, 'backupcert-report.html');
  let ephemeralPubKeyPath: string | null = null;

  if (keyMode === 'ephemeral') {
    ephemeralPubKeyPath = path.join(outDirAbs, 'backupcert.pub');
    await fsp.writeFile(ephemeralPubKeyPath, publicKeyPem, { mode: 0o644 });
  }

  await Promise.all([
    fsp.writeFile(reportJsonPath, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o644 }),
    fsp.writeFile(reportMdPath, renderMarkdownReport(envelope), { mode: 0o644 }),
    fsp.writeFile(reportHtmlPath, renderHtmlReport(envelope), { mode: 0o644 }),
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
}
