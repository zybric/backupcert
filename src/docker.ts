import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { performance } from 'node:perf_hooks';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { evaluateSqlStdout } from './assertions.js';
import {
  AssertionResult,
  BackupFormat,
  SqlAssertionSpec,
  TableInventoryEntry,
} from './types.js';

const execFileAsync = promisify(execFile);

const PG_USER = 'postgres';
const PG_DB = 'backupcert_verify';
const MAX_STDERR_CHARS = 2000;

export class DockerUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DockerUnavailableError';
  }
}

export class TimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TimeoutError';
  }
}

export function sanitizeStderr(raw: string, secrets: string[]): string {
  let clean = raw;
  for (const secret of secrets) {
    if (secret && secret.length > 0) {
      clean = clean.split(secret).join('[REDACTED]');
    }
  }
  clean = clean.replace(/\r/g, '').trim();
  if (clean.length > MAX_STDERR_CHARS) {
    return `...${clean.slice(clean.length - MAX_STDERR_CHARS)}`;
  }
  return clean;
}

interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

async function runProcess(
  command: string,
  args: string[],
  options: {
    timeoutMs: number;
    stdinText?: string;
    maxOutputBytes?: number;
  },
): Promise<ExecResult> {
  const maxOutputBytes = options.maxOutputBytes ?? 10 * 1024 * 1024;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, Math.max(1000, options.timeoutMs));

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdoutBytes < maxOutputBytes) {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes < maxOutputBytes) {
        stderrChunks.push(chunk);
        stderrBytes += chunk.length;
      }
    });

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
      // Ignore EPIPE when child exits early (e.g. SQL error before reading full stdin)
      if (err.code !== 'EPIPE') {
        reject(err);
      }
    });

    if (options.stdinText !== undefined) {
      child.stdin.end(options.stdinText, 'utf8');
    } else {
      child.stdin.end();
    }

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) {
        reject(new TimeoutError(`Command "${command} ${args[0] ?? ''}" timed out after ${options.timeoutMs}ms`));
        return;
      }
      resolve({
        exitCode: code ?? 1,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
      });
    });
  });
}

async function streamFileToDockerPsql(
  containerId: string,
  password: string,
  backupPath: string,
  gzipped: boolean,
  timeoutMs: number,
): Promise<ExecResult> {
  const args = [
    'exec',
    '-i',
    '-e',
    `PGPASSWORD=${password}`,
    containerId,
    'psql',
    '-h',
    '127.0.0.1',
    '-U',
    PG_USER,
    '-d',
    PG_DB,
    '-X',
    '-v',
    'ON_ERROR_STOP=1',
  ];

  return new Promise((resolve, reject) => {
    const child = spawn('docker', args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stderrBytes = 0;
    let timedOut = false;
    let streamError: Error | null = null;
    const maxCapture = 2 * 1024 * 1024;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, Math.max(1000, timeoutMs));

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdoutChunks.length < 256) {
        stdoutChunks.push(chunk);
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes < maxCapture) {
        stderrChunks.push(chunk);
        stderrBytes += chunk.length;
      }
    });

    const fileStream = fs.createReadStream(backupPath);
    const gunzipStream = gzipped ? zlib.createGunzip() : null;

    const abortStreams = () => {
      fileStream.destroy();
      if (gunzipStream) {
        gunzipStream.destroy();
      }
    };

    fileStream.on('error', (err) => {
      streamError = err;
      abortStreams();
      child.stdin.end();
      child.kill('SIGTERM');
    });

    if (gunzipStream) {
      gunzipStream.on('error', (err) => {
        streamError = new Error(`Failed to decompress gzipped SQL backup: ${err.message}`);
        abortStreams();
        child.stdin.end();
        child.kill('SIGTERM');
      });
    }

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EPIPE' || err.code === 'ERR_STREAM_DESTROYED') {
        abortStreams();
      } else {
        streamError = err;
        abortStreams();
      }
    });

    if (gunzipStream) {
      fileStream.pipe(gunzipStream).pipe(child.stdin);
    } else {
      fileStream.pipe(child.stdin);
    }

    child.on('error', (err) => {
      clearTimeout(timer);
      abortStreams();
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      abortStreams();
      if (timedOut) {
        reject(new TimeoutError(`Database restore timed out after ${timeoutMs}ms`));
        return;
      }
      if (streamError) {
        resolve({
          exitCode: code && code !== 0 ? code : 1,
          stdout: Buffer.concat(stdoutChunks).toString('utf8'),
          stderr: `${streamError.message}\n${Buffer.concat(stderrChunks).toString('utf8')}`.trim(),
        });
        return;
      }
      resolve({
        exitCode: code ?? 1,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
      });
    });
  });
}

export async function checkDockerAvailable(): Promise<string> {
  try {
    const { stdout } = await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      timeout: 15000,
    });
    return stdout.trim();
  } catch (err) {
    const e = err as NodeJS.ErrnoException & { stderr?: string };
    const detail = e.stderr?.trim() || e.message;
    throw new DockerUnavailableError(
      `Docker is not available or the Docker daemon is not running. Start Docker and try again. (${detail})`,
    );
  }
}

export interface EphemeralContainer {
  containerId: string;
  containerName: string;
  password: string;
}

export async function startEphemeralPostgres(
  pgImage: string,
  keepContainer: boolean,
  timeoutMs: number,
): Promise<EphemeralContainer> {
  const password = crypto.randomBytes(24).toString('hex');
  const containerName = `backupcert-${crypto.randomBytes(8).toString('hex')}`;

  const args = [
    'run',
    '-d',
    ...(keepContainer ? [] : ['--rm']),
    '--name',
    containerName,
    '--network',
    'none',
    '--label',
    'managed-by=backupcert',
    '-e',
    `POSTGRES_PASSWORD=${password}`,
    '-e',
    `POSTGRES_USER=${PG_USER}`,
    '-e',
    `POSTGRES_DB=${PG_DB}`,
    pgImage,
  ];

  const result = await runProcess('docker', args, { timeoutMs });
  if (result.exitCode !== 0) {
    const cleanedErr = sanitizeStderr(result.stderr, [password]);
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
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function waitForPostgresReady(
  container: EphemeralContainer,
  deadlineMs: number,
): Promise<void> {
  while (performance.now() < deadlineMs) {
    const remaining = Math.max(1000, Math.round(deadlineMs - performance.now()));
    // Check TCP loopback readiness to avoid the initdb Unix-socket false-ready window
    const ready = await runProcess(
      'docker',
      ['exec', container.containerId, 'pg_isready', '-h', '127.0.0.1', '-U', PG_USER, '-d', PG_DB],
      { timeoutMs: Math.min(5000, remaining) },
    );

    if (ready.exitCode === 0) {
      const probe = await runProcess(
        'docker',
        [
          'exec',
          '-e',
          `PGPASSWORD=${container.password}`,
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
        { timeoutMs: Math.min(5000, remaining) },
      );

      if (probe.exitCode === 0 && probe.stdout.trim() === '1') {
        return;
      }
    }

    // Check if container exited unexpectedly
    const state = await runProcess(
      'docker',
      ['inspect', '--format', '{{.State.Running}}', container.containerId],
      { timeoutMs: 5000 },
    );
    if (state.exitCode !== 0 || state.stdout.trim() !== 'true') {
      throw new Error('Ephemeral PostgreSQL container stopped unexpectedly during startup');
    }

    await sleep(250);
  }

  throw new TimeoutError('Timed out waiting for ephemeral PostgreSQL container to become ready');
}

export async function restoreBackupIntoContainer(
  container: EphemeralContainer,
  backupPath: string,
  format: BackupFormat,
  timeoutMs: number,
): Promise<{ success: boolean; exitCode: number; errorSummary: string | null }> {
  if (format === 'plain' || format === 'plain-gz') {
    const res = await streamFileToDockerPsql(
      container.containerId,
      container.password,
      backupPath,
      format === 'plain-gz',
      timeoutMs,
    );
    const cleanedErr = sanitizeStderr(res.stderr, [container.password]);
    return {
      success: res.exitCode === 0,
      exitCode: res.exitCode,
      errorSummary: res.exitCode === 0 ? null : cleanedErr || `psql exited with code ${res.exitCode}`,
    };
  }

  // Custom (.dump) or Tar (.tar): copy to fixed safe path inside container and run pg_restore
  const containerBackupPath = format === 'custom' ? '/tmp/backupcert.dump' : '/tmp/backupcert.tar';
  const cpResult = await runProcess(
    'docker',
    ['cp', backupPath, `${container.containerId}:${containerBackupPath}`],
    { timeoutMs },
  );
  if (cpResult.exitCode !== 0) {
    const cleanedErr = sanitizeStderr(cpResult.stderr, [container.password]);
    return {
      success: false,
      exitCode: cpResult.exitCode,
      errorSummary: `Failed to copy backup into container: ${cleanedErr}`,
    };
  }

  const formatFlag = format === 'custom' ? '--format=c' : '--format=t';
  const restoreResult = await runProcess(
    'docker',
    [
      'exec',
      '-e',
      `PGPASSWORD=${container.password}`,
      container.containerId,
      'pg_restore',
      '-h',
      '127.0.0.1',
      '-U',
      PG_USER,
      '-d',
      PG_DB,
      formatFlag,
      '--no-owner',
      '--no-privileges',
      '--exit-on-error',
      containerBackupPath,
    ],
    { timeoutMs },
  );

  const cleanedErr = sanitizeStderr(restoreResult.stderr, [container.password]);
  return {
    success: restoreResult.exitCode === 0,
    exitCode: restoreResult.exitCode,
    errorSummary:
      restoreResult.exitCode === 0
        ? null
        : cleanedErr || `pg_restore exited with code ${restoreResult.exitCode}`,
  };
}

async function runReadOnlyPsql(
  container: EphemeralContainer,
  sql: string,
  timeoutMs: number,
  statementTimeoutMs = 30000,
): Promise<ExecResult> {
  const effectiveStmtTimeout = Math.max(1000, Math.min(statementTimeoutMs, timeoutMs));
  const pgOptions = `-c default_transaction_read_only=on -c statement_timeout=${effectiveStmtTimeout}`;
  const trimmedSql = sql.trim().replace(/;+\s*$/, '');
  const wrappedSql = `BEGIN TRANSACTION READ ONLY;\n${trimmedSql};\nROLLBACK;\n`;

  return runProcess(
    'docker',
    [
      'exec',
      '-i',
      '-e',
      `PGPASSWORD=${container.password}`,
      '-e',
      `PGOPTIONS=${pgOptions}`,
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
      '-F',
      '\t',
      '-v',
      'ON_ERROR_STOP=1',
    ],
    {
      timeoutMs,
      stdinText: wrappedSql,
    },
  );
}

export async function queryPostgresVersion(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<string | null> {
  const res = await runReadOnlyPsql(container, 'SELECT version()', timeoutMs, 10000);
  if (res.exitCode !== 0) {
    return null;
  }
  const line = res.stdout.trim().split(/\r?\n/)[0]?.trim();
  return line || null;
}

const INVENTORY_WITH_XPATH_SQL = `
SELECT COALESCE(json_agg(t ORDER BY t.schema_name, t.table_name), '[]'::json)
FROM (
  SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    (
      SELECT count(*)::bigint
      FROM pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    ) AS column_count,
    (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text::bigint AS row_count
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND n.nspname NOT LIKE 'pg_temp_%'
) t
`;

const INVENTORY_METADATA_ONLY_SQL = `
SELECT COALESCE(json_agg(t ORDER BY t.schema_name, t.table_name), '[]'::json)
FROM (
  SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    (
      SELECT count(*)::bigint
      FROM pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    ) AS column_count
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND n.nspname NOT LIKE 'pg_temp_%'
) t
`;

function quotePgIdentifier(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

export async function inspectRestoredInventory(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<TableInventoryEntry[]> {
  const fastRes = await runReadOnlyPsql(container, INVENTORY_WITH_XPATH_SQL, timeoutMs, timeoutMs);
  if (fastRes.exitCode === 0) {
    const parsed = JSON.parse(fastRes.stdout.trim() || '[]') as Array<{
      schema_name: string;
      table_name: string;
      column_count: number;
      row_count: number;
    }>;
    return parsed.map((row) => ({
      schema: row.schema_name,
      table: row.table_name,
      columnCount: Number(row.column_count),
      rowCount: Number(row.row_count),
    }));
  }

  // Fallback for custom Postgres builds compiled without libxml
  const metaRes = await runReadOnlyPsql(container, INVENTORY_METADATA_ONLY_SQL, timeoutMs, 30000);
  if (metaRes.exitCode !== 0) {
    const cleaned = sanitizeStderr(metaRes.stderr, [container.password]);
    throw new Error(`Failed to inspect restored database schema: ${cleaned}`);
  }

  const tables = JSON.parse(metaRes.stdout.trim() || '[]') as Array<{
    schema_name: string;
    table_name: string;
    column_count: number;
  }>;

  const entries: TableInventoryEntry[] = [];
  for (const t of tables) {
    const countSql = `SELECT count(*)::bigint FROM ${quotePgIdentifier(t.schema_name)}.${quotePgIdentifier(t.table_name)}`;
    const countRes = await runReadOnlyPsql(container, countSql, timeoutMs, 30000);
    if (countRes.exitCode !== 0) {
      const cleaned = sanitizeStderr(countRes.stderr, [container.password]);
      throw new Error(`Failed to count rows in ${t.schema_name}.${t.table_name}: ${cleaned}`);
    }
    entries.push({
      schema: t.schema_name,
      table: t.table_name,
      columnCount: Number(t.column_count),
      rowCount: Number(countRes.stdout.trim()),
    });
  }

  return entries;
}

export async function runReadOnlySqlAssertion(
  container: EphemeralContainer,
  spec: SqlAssertionSpec,
  timeoutMs: number,
): Promise<AssertionResult> {
  try {
    const res = await runReadOnlyPsql(container, spec.sql, timeoutMs, Math.min(30000, timeoutMs));
    if (res.exitCode !== 0) {
      const cleanedErr = sanitizeStderr(res.stderr, [container.password]);
      return {
        type: 'sql',
        name: spec.name,
        passed: false,
        expected: 'truthy or non-zero first column',
        actual: null,
        detail: `SQL assertion error: ${cleanedErr || `psql exited with code ${res.exitCode}`}`,
      };
    }
    return evaluateSqlStdout(spec, res.stdout);
  } catch (err) {
    return {
      type: 'sql',
      name: spec.name,
      passed: false,
      expected: 'truthy or non-zero first column',
      actual: null,
      detail: `SQL assertion failed: ${(err as Error).message}`,
    };
  }
}

export async function destroyContainer(containerId: string): Promise<boolean> {
  try {
    await runProcess('docker', ['rm', '-f', containerId], { timeoutMs: 30000 });
  } catch {
    // Ignore errors from rm -f if container was already removed by --rm
  }

  // Verify destruction via docker inspect
  try {
    const inspect = await runProcess('docker', ['inspect', containerId], { timeoutMs: 10000 });
    return inspect.exitCode !== 0;
  } catch {
    return false;
  }
}

export function destroyContainerSync(containerId: string): void {
  try {
    execFileSync('docker', ['rm', '-f', containerId], {
      stdio: 'ignore',
      timeout: 15000,
    });
  } catch {
    // Best-effort cleanup on signal termination
  }
}
