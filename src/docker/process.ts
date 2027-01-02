import { execFile, spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';
import { validateReadOnlyAssertionSql } from '../assertions.js';

const execFileAsync = promisify(execFile);

export const PG_USER = 'postgres';
export const PG_DB = 'backupcert_verify';
export const MAX_SET_TIMEOUT_MS = 0x7fffffff;

export function clampTimeoutMs(timeoutMs: number): number {
  return Math.min(MAX_SET_TIMEOUT_MS, Math.max(1, Math.round(timeoutMs)));
}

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

export function remainingTimeoutMs(deadlineMs: number, nowMs = performance.now()): number {
  const remaining = Math.round(deadlineMs - nowMs);
  if (remaining <= 0) {
    throw new TimeoutError('Operation exceeded the configured --timeout budget');
  }
  return remaining;
}

export interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  stderrTruncated?: boolean;
}

/**
 * Environment variables stripped from spawned Docker CLI subprocesses as defense-in-depth
 * against glibc CVE-2026-136270 (`OUTPUT_CHARSET=UTF-7` + `LANGUAGE` setuid escalation).
 * BackupCert also never passes `-e OUTPUT_CHARSET` or `-e LANGUAGE` into containers.
 */
export const STRIPPED_DOCKER_ENV_VARS = new Set(['OUTPUT_CHARSET', 'LANGUAGE']);

export function buildSanitizedDockerEnv(
  extraEnv?: NodeJS.ProcessEnv,
  baseEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const envMap = new Map<string, string | undefined>();
  for (const [key, value] of Object.entries(baseEnv)) {
    if (!STRIPPED_DOCKER_ENV_VARS.has(key)) {
      envMap.set(key, value);
    }
  }
  if (extraEnv) {
    for (const [key, value] of Object.entries(extraEnv)) {
      if (!STRIPPED_DOCKER_ENV_VARS.has(key)) {
        envMap.set(key, value);
      }
    }
  }
  return Object.fromEntries(envMap) as NodeJS.ProcessEnv;
}

export async function runProcess(
  command: string,
  args: string[],
  options: {
    timeoutMs: number;
    stdinText?: string;
    maxOutputBytes?: number;
    env?: NodeJS.ProcessEnv;
  },
): Promise<ExecResult> {
  if (options.timeoutMs <= 0) {
    throw new TimeoutError(`Command "${command} ${args[0] ?? ''}" exceeded remaining timeout budget`);
  }

  const maxOutputBytes = options.maxOutputBytes ?? 10 * 1024 * 1024;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: buildSanitizedDockerEnv(options.env),
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stderrTruncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, clampTimeoutMs(options.timeoutMs));

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdoutBytes < maxOutputBytes) {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes < maxOutputBytes) {
        const remaining = maxOutputBytes - stderrBytes;
        if (chunk.length <= remaining) {
          stderrChunks.push(chunk);
          stderrBytes += chunk.length;
        } else {
          stderrChunks.push(chunk.subarray(0, remaining));
          stderrBytes += remaining;
          stderrTruncated = true;
        }
      } else {
        stderrTruncated = true;
      }
    });

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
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
        stderrTruncated,
      });
    });
  });
}

export async function checkDockerAvailable(): Promise<string> {
  try {
    const { stdout } = await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      timeout: 15000,
      env: buildSanitizedDockerEnv(),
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
  roUser?: string;
  roPassword?: string;
  supportsEventTriggersGuc?: boolean;
}

export const UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE =
  /FATAL:\s+unrecognized configuration parameter "event_triggers"/i;

export function getContainerSecrets(container: EphemeralContainer): string[] {
  const secrets = [container.password];
  if (container.roPassword) {
    secrets.push(container.roPassword);
  }
  return secrets;
}

/**
 * Builds hardened `docker exec ... psql` arguments for executing read-only SQL via `-c`
 * (never stdin). Because the first `-c` begins with `BEGIN TRANSACTION READ ONLY;`,
 * `psql` sends the string directly to PostgreSQL without parsing backslash meta-commands
 * (`\!`, `\i`, `\copy`), while keeping trailing `--` single-line comments valid.
 * Passes `PGPASSWORD` by name only so secrets are inherited via process env, never argv.
 */
export function buildReadOnlyPsqlArgs(params: {
  containerId: string;
  user: string;
  password?: string;
  sql: string;
  statementTimeoutMs: number;
  searchPath?: string;
  disableEventTriggers?: boolean;
}): string[] {
  if (params.disableEventTriggers && params.user !== PG_USER) {
    throw new Error('disableEventTriggers is only permitted for superuser inspection queries');
  }
  const effectiveStmtTimeout = Math.min(
    MAX_SET_TIMEOUT_MS,
    Math.max(1000, Math.round(params.statementTimeoutMs)),
  );
  const pgOptionParts = [
    '-c default_transaction_read_only=on',
    `-c statement_timeout=${effectiveStmtTimeout}`,
  ];
  if (params.user === PG_USER) {
    pgOptionParts.push('-c role=none');
  }
  if (params.searchPath) {
    pgOptionParts.push(`-c search_path=${params.searchPath}`);
  }
  if (params.disableEventTriggers) {
    pgOptionParts.push('-c event_triggers=off');
  }
  const pgOptions = pgOptionParts.join(' ');
  const trimmedSql = params.sql.trim();
  validateReadOnlyAssertionSql(trimmedSql);
  const queryCommand = `BEGIN TRANSACTION READ ONLY;\n${trimmedSql}`;

  return [
    'exec',
    '-u',
    PG_USER,
    '-e',
    'PGPASSWORD',
    '-e',
    `PGOPTIONS=${pgOptions}`,
    params.containerId,
    'psql',
    '-h',
    '127.0.0.1',
    '-U',
    params.user,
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
    '-c',
    queryCommand,
    '-c',
    'ROLLBACK',
  ];
}

export async function runReadOnlyPsql(
  container: EphemeralContainer,
  sql: string,
  timeoutMs: number,
  options?: {
    statementTimeoutMs?: number;
    useReadOnlyRole?: boolean;
    searchPath?: string;
  },
): Promise<ExecResult> {
  const statementTimeoutMs = Math.min(options?.statementTimeoutMs ?? 30000, timeoutMs);
  const useRo = options?.useReadOnlyRole === true;
  if (useRo && (!container.roUser || !container.roPassword)) {
    throw new Error('Read-only assertion role has not been initialized');
  }

  const password = useRo ? (container.roPassword as string) : container.password;
  const tryWithEventTriggersOff = !useRo && container.supportsEventTriggersGuc !== false;
  const args = buildReadOnlyPsqlArgs({
    containerId: container.containerId,
    user: useRo ? (container.roUser as string) : PG_USER,
    sql,
    statementTimeoutMs,
    searchPath: options?.searchPath,
    disableEventTriggers: tryWithEventTriggersOff,
  });

  const res = await runProcess('docker', args, {
    timeoutMs,
    env: { PGPASSWORD: password },
  });
  if (
    tryWithEventTriggersOff &&
    res.exitCode !== 0 &&
    UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE.test(res.stderr)
  ) {
    container.supportsEventTriggersGuc = false;
    const fallbackArgs = buildReadOnlyPsqlArgs({
      containerId: container.containerId,
      user: PG_USER,
      sql,
      statementTimeoutMs,
      searchPath: options?.searchPath,
      disableEventTriggers: false,
    });
    return runProcess('docker', fallbackArgs, {
      timeoutMs,
      env: { PGPASSWORD: password },
    });
  }
  if (tryWithEventTriggersOff && res.exitCode === 0) {
    container.supportsEventTriggersGuc = true;
  }
  return res;
}
