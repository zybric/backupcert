import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { isValidDockerImageRef, stripUnsafeControlAndBidi } from './sanitize.js';
import { DEFAULT_PG_IMAGE } from './types.js';
import {
  EphemeralContainer,
  PG_DB,
  PG_USER,
  buildSanitizedDockerEnv,
  clampTimeoutMs,
  remainingTimeoutMs,
  runProcess,
} from './docker/process.js';
import { sanitizeStderr } from './docker/stderr-redaction.js';

// Re-export all submodule public symbols so existing callers and tests keep exact import paths.
export {
  DockerUnavailableError,
  STRIPPED_DOCKER_ENV_VARS,
  TimeoutError,
  buildReadOnlyPsqlArgs,
  buildSanitizedDockerEnv,
  checkDockerAvailable,
  remainingTimeoutMs,
} from './docker/process.js';
export type { EphemeralContainer } from './docker/process.js';
export { sanitizeStderr } from './docker/stderr-redaction.js';
export { createPlainSqlRestoreGuard } from './docker/plain-sql-guard.js';
export {
  DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES,
  DEFAULT_MAX_GZIP_EXPANSION_RATIO,
  DEFAULT_MIN_GZIP_RATIO_CHECK_BYTES,
  buildPlainSqlEofTrailer,
  formatExpectedEofSentinelLine,
  hasTrailingEofSentinel,
  isPsqlRawStderrErrorLine,
  streamHandleWithSha256,
} from './docker/stream.js';
export {
  PSQL_RESTRICT_REQUIRED_DIAGNOSTIC_HINT,
  PSQL_RESTRICT_REQUIRED_ERROR_SUMMARY,
  buildRestoreInvocationSpec,
  classifyRestoreDiagnostics,
  probePsqlRestrictSupport,
  restoreBackupIntoContainer,
} from './docker/restore.js';
export type { RestoreBackupResult, RestoreInvocationSpec } from './docker/restore.js';
export {
  buildReadOnlyRoleSetupSql,
  buildSuperuserSetupPsqlArgs,
  buildSuperuserSetupPsqlStdin,
  runReadOnlySqlAssertion,
  setupReadOnlyAssertionRole,
} from './docker/role-setup.js';
export {
  EXTENSIONS_INVENTORY_SQL,
  INVENTORY_METADATA_ONLY_SQL,
  INVENTORY_WITH_XPATH_SQL,
  MAX_EXTENSIONS_INVENTORY,
  inspectRestoredExtensions,
  inspectRestoredInventory,
  parseRestoredExtensionsJson,
  parseRestoredInventoryJson,
  queryPostgresVersion,
  quotePgIdentifier,
} from './docker/inventory.js';
export type { RestoredTableInventoryEntry } from './docker/inventory.js';

export function generateContainerName(): string {
  return `backupcert-${crypto.randomBytes(8).toString('hex')}`;
}

export const CONTAINER_PIDS_LIMIT = 256;
export const CONTAINER_MEMORY_LIMIT = '1g';
export const CONTAINER_MEMORY_SWAP_LIMIT = '1g';
export const CONTAINER_REQUIRED_CAPS = [
  'CHOWN',
  'DAC_OVERRIDE',
  'FOWNER',
  'SETGID',
  'SETUID',
] as const;

const ALPINE_IMAGE_TAG_RE = /(?:^|[-._])alpine(?:$|[-._0-9])/i;
const NEGATED_ALPINE_TAG_RE = /(?:^|[-._])(?:non|not|no|without)[-._]alpine(?:$|[-._0-9])/i;
const GLIBC_DISTRO_TAG_RE =
  /(?:^|[-._])(?:bookworm|bullseye|trixie|buster|sid|debian|ubuntu|glibc|noble|jammy|focal|rhel|ubi\d*|centos|fedora|rocky|alma)(?:$|[-._0-9])/i;

/**
 * Returns true when a Docker image reference explicitly carries an Alpine/musl tag
 * (e.g. `postgres:16-alpine`, `postgres:17-alpine3.21`, `postgis/postgis:16-3.4-alpine`),
 * rejecting negated tags (`non-alpine`, `not-alpine`, `no-alpine`) and hybrid glibc tags
 * (`alpine-bookworm`, `alpine-debian`, `alpine-ubuntu`, `alpine-glibc`, etc.).
 * Alpine/musl images are unaffected by glibc CVE-2026-136270.
 */
export function isAlpinePostgresImage(pgImage: string): boolean {
  if (!isValidDockerImageRef(pgImage)) {
    return false;
  }
  const trimmed = pgImage.trim();
  const withoutDigest = trimmed.split('@')[0] ?? '';
  const lastSlash = withoutDigest.lastIndexOf('/');
  const lastSegment = lastSlash === -1 ? withoutDigest : withoutDigest.slice(lastSlash + 1);
  const colonIdx = lastSegment.indexOf(':');
  if (colonIdx === -1) {
    return false;
  }
  const tag = lastSegment.slice(colonIdx + 1);
  if (tag.length === 0 || !ALPINE_IMAGE_TAG_RE.test(tag)) {
    return false;
  }
  if (NEGATED_ALPINE_TAG_RE.test(tag) || GLIBC_DISTRO_TAG_RE.test(tag)) {
    return false;
  }
  return true;
}

/**
 * Returns a non-breaking security warning when a custom `--pg-image` does not use an
 * Alpine/musl tag, alerting operators to glibc CVE-2026-136270 requirements for
 * Debian-based `postgres` / `postgis` images.
 */
export function getNonAlpineImageWarning(pgImage: string): string | null {
  if (isAlpinePostgresImage(pgImage)) {
    return null;
  }
  const safeImage = stripUnsafeControlAndBidi(pgImage.trim());
  return (
    `Custom --pg-image "${safeImage}" does not use an Alpine/musl tag. ` +
    'Debian/glibc-based PostgreSQL and PostGIS images are exposed to CVE-2026-136270 ' +
    'unless built with glibc patched on or after 2026-12-08. BackupCert enforces ' +
    '--security-opt=no-new-privileges:true and --cap-drop=ALL, and recommends using a ' +
    `postgres:*-alpine image (default: ${DEFAULT_PG_IMAGE}).`
  );
}

/**
 * Builds hardened `docker run` arguments for ephemeral restore containers.
 * Unconditionally enforces `--network none`, `--security-opt=no-new-privileges:true`
 * (blocking setuid escalation such as `su` under CVE-2026-136270 even for custom glibc
 * images), `--cap-drop=ALL`, resource limits, and minimal environment forwarding
 * (never forwarding `OUTPUT_CHARSET` or `LANGUAGE`).
 */
export function buildDockerRunArgs(params: {
  pgImage: string;
  keepContainer: boolean;
  containerName: string;
}): string[] {
  if (!isValidDockerImageRef(params.pgImage)) {
    throw new Error(`Invalid PostgreSQL Docker image "${params.pgImage}"`);
  }
  const image = params.pgImage.trim();

  return [
    'run',
    '-d',
    ...(params.keepContainer ? [] : ['--rm']),
    '--name',
    params.containerName,
    '--network',
    'none',
    '--security-opt=no-new-privileges:true',
    '--cap-drop=ALL',
    ...CONTAINER_REQUIRED_CAPS.flatMap((cap) => ['--cap-add', cap]),
    '--pids-limit',
    String(CONTAINER_PIDS_LIMIT),
    '--memory',
    CONTAINER_MEMORY_LIMIT,
    '--memory-swap',
    CONTAINER_MEMORY_SWAP_LIMIT,
    '--label',
    'managed-by=backupcert',
    '-e',
    'POSTGRES_PASSWORD',
    '-e',
    `POSTGRES_USER=${PG_USER}`,
    '-e',
    `POSTGRES_DB=${PG_DB}`,
    image,
  ];
}

export async function startEphemeralPostgres(
  pgImage: string,
  keepContainer: boolean,
  timeoutMs: number,
  containerName = generateContainerName(),
): Promise<EphemeralContainer> {
  const password = crypto.randomBytes(24).toString('hex');
  const args = buildDockerRunArgs({ pgImage, keepContainer, containerName });

  const result = await runProcess('docker', args, {
    timeoutMs,
    env: { POSTGRES_PASSWORD: password },
  });
  if (result.exitCode !== 0) {
    const cleanedErr = sanitizeStderr(result.stderr, [password], {
      truncated: result.stderrTruncated,
    });
    throw new Error(`Failed to start ephemeral PostgreSQL container (${pgImage}): ${cleanedErr}`);
  }

  const containerId = result.stdout.trim();
  if (!containerId) {
    throw new Error('Docker did not return a container ID');
  }

  return {
    containerId,
    containerName,
    password,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, clampTimeoutMs(ms)));
}

export async function waitForPostgresReady(
  container: EphemeralContainer,
  deadlineMs: number,
): Promise<void> {
  while (true) {
    const remaining = remainingTimeoutMs(deadlineMs);
    // Check TCP loopback readiness to avoid the initdb Unix-socket false-ready window
    const ready = await runProcess(
      'docker',
      [
        'exec',
        '-u',
        PG_USER,
        container.containerId,
        'pg_isready',
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
      ],
      { timeoutMs: Math.min(5000, remaining) },
    );

    if (ready.exitCode === 0) {
      const probeRemaining = remainingTimeoutMs(deadlineMs);
      const probe = await runProcess(
        'docker',
        [
          'exec',
          '-u',
          PG_USER,
          '-e',
          'PGPASSWORD',
          '-e',
          'PGOPTIONS=-c role=none',
          container.containerId,
          'psql',
          '-h',
          '127.0.0.1',
          '-U',
          PG_USER,
          '-d',
          PG_DB,
          '-X',
          '-q',
          '-t',
          '-A',
          '-c',
          'SELECT 1',
        ],
        {
          timeoutMs: Math.min(5000, probeRemaining),
          env: { PGPASSWORD: container.password },
        },
      );

      if (probe.exitCode === 0 && probe.stdout.trim() === '1') {
        return;
      }
    }

    // Check if container exited unexpectedly
    const stateRemaining = remainingTimeoutMs(deadlineMs);
    const state = await runProcess(
      'docker',
      ['inspect', '--format', '{{.State.Running}}', container.containerId],
      { timeoutMs: Math.min(5000, stateRemaining) },
    );
    if (state.exitCode !== 0 || state.stdout.trim() !== 'true') {
      throw new Error('Ephemeral PostgreSQL container stopped unexpectedly during startup');
    }

    const sleepRemaining = remainingTimeoutMs(deadlineMs);
    await sleep(Math.min(250, sleepRemaining));
  }
}

export async function destroyContainer(containerRef: string): Promise<boolean> {
  try {
    await runProcess('docker', ['rm', '-f', containerRef], { timeoutMs: 30000 });
  } catch {
    // Ignore errors from rm -f if container was already removed by --rm or never created
  }

  // Verify destruction via docker inspect
  try {
    const inspect = await runProcess('docker', ['inspect', containerRef], { timeoutMs: 10000 });
    return inspect.exitCode !== 0;
  } catch {
    return false;
  }
}

export function destroyContainerSync(containerRef: string): void {
  try {
    execFileSync('docker', ['rm', '-f', containerRef], {
      stdio: 'ignore',
      timeout: 15000,
      env: buildSanitizedDockerEnv(),
    });
  } catch {
    // Best-effort cleanup on signal termination
  }
}
