import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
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

export function remainingTimeoutMs(deadlineMs: number, nowMs = performance.now()): number {
  const remaining = Math.round(deadlineMs - nowMs);
  if (remaining <= 0) {
    throw new TimeoutError('Operation exceeded the configured --timeout budget');
  }
  return remaining;
}

export function generateContainerName(): string {
  return `backupcert-${crypto.randomBytes(8).toString('hex')}`;
}

const PG_DIAGNOSTIC_HEADER_RE =
  /^(?:(?:psql|pg_restore):|(?:(?:psql|pg_restore)(?::[^\n:]*)*:\s*)?(?:ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DETAIL|HINT|CONTEXT|LINE\s+\d+|STATEMENT|QUERY|Command was):)/i;
const PG_COPY_TAG_HEADER_RE = /^COPY\s+(?:\d+|["a-zA-Z_][\w."]*)/;
const PG_REDACTED_STMT_LINE_RE =
  /^((?:(?:psql|pg_restore)(?::[^\n:]*)*:\s*)?(?:LINE\s+\d+|STATEMENT|QUERY|Command was):)\s*.*$/i;

// PostgreSQL error/detail messages whose trailing double-quoted literal echoes user input
const PG_TRAILING_QUOTED_LITERAL_PATTERNS: ReadonlyArray<{
  closed: RegExp;
  unclosed: RegExp;
}> = [
  /(\binvalid input syntax for(?:\s+type)?\s+[^:\n]+:\s*)/i,
  /(\binvalid input value for enum\s+[^:\n]+:\s*)/i,
  /(\b(?:date\/time(?:\s+field)?|timestamp|time|interval)\s+(?:value\s+)?out of range:\s*)/i,
  /(\bmalformed\s+(?:array|record|range|multirange)\s+literal:\s*)/i,
  /(\bvalue too long for type\s+[^:\n]+:\s*)/i,
  /(\bsyntax error in\s+(?:tsquery|tsvector):\s*)/i,
  /(\binvalid\s+(?:cidr|inet|mask length|macaddr8?|uuid|bytea|json|xml|money|bit|numeric|integer|boolean)\s+(?:value|syntax|literal|input):\s*)/i,
  /(\binvalid\s+(?:hexadecimal|octal|binary)\s+digit:\s*)/i,
  /(\binvalid value for parameter\s+"[^"]*":\s*)/i,
  /(\bDETAIL:\s*Expected\s+[^:\n]+,\s*but found\s+)/i,
  /(\b(?:syntax error|trailing junk after [^:\n]+|unterminated quoted (?:string|identifier))\s+at or near\s+)/i,
  /(\b(?:unrecognized|invalid)\s+unit\s+)/i,
].map((prefix) => ({
  closed: new RegExp(`${prefix.source}"(.*)"(\\.?)\\s*$`, 'i'),
  unclosed: new RegExp(`${prefix.source}"[^\\n]*$`, 'i'),
}));

// PostgreSQL error/detail messages where a double-quoted user literal precedes a fixed clause
const PG_INLINE_QUOTED_LITERAL_PATTERNS: ReadonlyArray<{
  closed: RegExp;
  unclosed: RegExp;
}> = [
  {
    closed: /(\binvalid value\s+)"(.*)"(\s+for\s+)/i,
    unclosed: /(\binvalid value\s+)"[^"]*$/i,
  },
  {
    closed: /((?<!invalid\s)\bvalue\s+)"(.*)"(\s+is (?:out of range|too long) for type\b)/i,
    unclosed: /((?<!invalid\s)\bvalue\s+)"[^"]*$/i,
  },
  {
    closed: /(\btime zone\s+)"(.*)"(\s+not recognized\b)/i,
    unclosed: /(\btime zone\s+)"[^"]*$/i,
  },
  {
    closed: /(\bDETAIL:\s*Token\s+)"(.*)"(\s+is invalid\.?)/i,
    unclosed: /(\bDETAIL:\s*Token\s+)"[^"]*$/i,
  },
  {
    closed: /(\bDETAIL:\s*Character\s+)"(.*)"(\s+must be escaped\.?)/i,
    unclosed: /(\bDETAIL:\s*Character\s+)"[^"]*$/i,
  },
];

function isPgDiagnosticHeader(trimmedStart: string): boolean {
  return PG_DIAGNOSTIC_HEADER_RE.test(trimmedStart) || PG_COPY_TAG_HEADER_RE.test(trimmedStart);
}

function redactDiagnosticLine(originalLine: string): {
  line: string;
  enterRedactedBlock: boolean;
} {
  let line = originalLine;
  let enterRedactedBlock = false;

  // Redact DETAIL: [Partition key of the] Failing row contains (... (single-line or multiline)
  if (/\bDETAIL:\s*(?:Partition key of the\s+)?Failing row contains\s*\(/i.test(line)) {
    line = line.replace(
      /(\bDETAIL:\s*(?:Partition key of the\s+)?Failing row contains\s*)\([\s\S]*$/i,
      '$1([REDACTED]).',
    );
    enterRedactedBlock = true;
  }

  // Redact DETAIL: Key (col1, col2)=(raw_value... (single-line or multiline)
  const detailKeyMatch = /^([\s\S]*?\bDETAIL:\s*Key\s*\(.+?\)=)\(([\s\S]*)$/i.exec(line);
  if (detailKeyMatch) {
    const prefix = detailKeyMatch[1] ?? '';
    const rest = detailKeyMatch[2] ?? '';
    const safeSuffixMatch =
      /\)\s*((?:already exists\.?|is not present in table "(?:[^"]|"")*"\.?|is still referenced from table "(?:[^"]|"")*"\.?))\s*$/i.exec(
        rest,
      );
    if (safeSuffixMatch) {
      line = `${prefix}([REDACTED]) ${safeSuffixMatch[1]}`;
    } else if (/\)\s*conflicts\b/i.test(rest)) {
      line = `${prefix}([REDACTED]) conflicts with existing key ([REDACTED]).`;
    } else {
      line = `${prefix}([REDACTED])`;
    }
    enterRedactedBlock = true;
  }

  // Redact CONTEXT: COPY <table>, line N[, column <col>]: <raw row payload>
  if (/\bCONTEXT:\s*COPY\b/i.test(line)) {
    line = line.replace(
      /(\bCONTEXT:\s*COPY\b[^:\n]*,\s*line\s+\d+(?:,\s*column\s+[^:\n]+)?:\s*).+$/i,
      '$1[REDACTED]',
    );
    enterRedactedBlock = true;
  }

  // Redact PostgreSQL trailing double-quoted value literals (closed or multiline unclosed)
  for (const pattern of PG_TRAILING_QUOTED_LITERAL_PATTERNS) {
    if (pattern.closed.test(line)) {
      line = line.replace(pattern.closed, '$1"[REDACTED]"$3');
    } else if (pattern.unclosed.test(line)) {
      line = line.replace(pattern.unclosed, '$1"[REDACTED]"');
      enterRedactedBlock = true;
    }
  }

  // Redact PostgreSQL mid-sentence double-quoted value literals (closed or multiline unclosed)
  for (const pattern of PG_INLINE_QUOTED_LITERAL_PATTERNS) {
    if (pattern.closed.test(line)) {
      line = line.replace(pattern.closed, '$1"[REDACTED]"$3');
    } else if (pattern.unclosed.test(line)) {
      line = line.replace(pattern.unclosed, '$1"[REDACTED]"');
      enterRedactedBlock = true;
    }
  }

  return { line, enterRedactedBlock };
}

/**
 * Sanitizes PostgreSQL / Docker stderr to prevent secrets and raw production
 * row data (DETAIL tuples, COPY contexts, LINE/STATEMENT/Command literals,
 * and PostgreSQL error value literals) from leaking into compliance reports.
 */
export function sanitizeStderr(raw: string, secrets: string[]): string {
  let clean = raw;
  for (const secret of secrets) {
    if (secret && secret.length > 0) {
      clean = clean.split(secret).join('[REDACTED]');
    }
  }
  clean = clean.replace(/\r\n?/g, '\n');

  const lines = clean.split('\n');
  const sanitizedLines: string[] = [];
  let inRedactedBlock = false;

  for (const originalLine of lines) {
    const trimmedStart = originalLine.trimStart();

    // Redact LINE N:, STATEMENT:, QUERY:, Command was: and suppress subsequent continuation lines
    const stmtMatch = PG_REDACTED_STMT_LINE_RE.exec(trimmedStart);
    if (stmtMatch) {
      sanitizedLines.push(`${stmtMatch[1]} [REDACTED]`);
      inRedactedBlock = true;
      continue;
    }

    if (isPgDiagnosticHeader(trimmedStart)) {
      const redacted = redactDiagnosticLine(originalLine);
      inRedactedBlock = redacted.enterRedactedBlock;
      sanitizedLines.push(redacted.line);
      continue;
    }

    // Drop continuation lines belonging to a redacted DETAIL / STATEMENT / LINE / Command / COPY / literal block
    if (inRedactedBlock) {
      continue;
    }

    // Redact standalone inline diagnostic fragments if prefixed unexpectedly
    const redacted = redactDiagnosticLine(originalLine);
    inRedactedBlock = redacted.enterRedactedBlock;
    sanitizedLines.push(redacted.line);
  }

  const joined = sanitizedLines.join('\n').trim();
  if (joined.length > MAX_STDERR_CHARS) {
    return `...${joined.slice(joined.length - MAX_STDERR_CHARS)}`;
  }
  return joined;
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
  if (options.timeoutMs <= 0) {
    throw new TimeoutError(`Command "${command} ${args[0] ?? ''}" exceeded remaining timeout budget`);
  }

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
    }, Math.max(1, Math.round(options.timeoutMs)));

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
  if (timeoutMs <= 0) {
    throw new TimeoutError('Database restore exceeded remaining timeout budget');
  }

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
    }, Math.max(1, Math.round(timeoutMs)));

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
  roUser?: string;
  roPassword?: string;
}

function getContainerSecrets(container: EphemeralContainer): string[] {
  const secrets = [container.password];
  if (container.roPassword) {
    secrets.push(container.roPassword);
  }
  return secrets;
}

export async function startEphemeralPostgres(
  pgImage: string,
  keepContainer: boolean,
  timeoutMs: number,
  containerName = generateContainerName(),
): Promise<EphemeralContainer> {
  const password = crypto.randomBytes(24).toString('hex');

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
  while (true) {
    const remaining = remainingTimeoutMs(deadlineMs);
    // Check TCP loopback readiness to avoid the initdb Unix-socket false-ready window
    const ready = await runProcess(
      'docker',
      ['exec', container.containerId, 'pg_isready', '-h', '127.0.0.1', '-U', PG_USER, '-d', PG_DB],
      { timeoutMs: Math.min(5000, remaining) },
    );

    if (ready.exitCode === 0) {
      const probeRemaining = remainingTimeoutMs(deadlineMs);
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
        { timeoutMs: Math.min(5000, probeRemaining) },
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

export async function restoreBackupIntoContainer(
  container: EphemeralContainer,
  backupPath: string,
  format: BackupFormat,
  timeoutMs: number,
): Promise<{ success: boolean; exitCode: number; errorSummary: string | null }> {
  const resolvedBackupPath = await fsp.realpath(backupPath);

  if (format === 'plain' || format === 'plain-gz') {
    const res = await streamFileToDockerPsql(
      container.containerId,
      container.password,
      resolvedBackupPath,
      format === 'plain-gz',
      timeoutMs,
    );
    const cleanedErr = sanitizeStderr(res.stderr, getContainerSecrets(container));
    return {
      success: res.exitCode === 0,
      exitCode: res.exitCode,
      errorSummary: res.exitCode === 0 ? null : cleanedErr || `psql exited with code ${res.exitCode}`,
    };
  }

  // Custom (.dump) or Tar (.tar): copy (following symlinks via -L + realpath) to fixed safe path
  const containerBackupPath = format === 'custom' ? '/tmp/backupcert.dump' : '/tmp/backupcert.tar';
  const cpResult = await runProcess(
    'docker',
    ['cp', '-L', resolvedBackupPath, `${container.containerId}:${containerBackupPath}`],
    { timeoutMs },
  );
  if (cpResult.exitCode !== 0) {
    const cleanedErr = sanitizeStderr(cpResult.stderr, getContainerSecrets(container));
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

  const cleanedErr = sanitizeStderr(restoreResult.stderr, getContainerSecrets(container));
  return {
    success: restoreResult.exitCode === 0,
    exitCode: restoreResult.exitCode,
    errorSummary:
      restoreResult.exitCode === 0
        ? null
        : cleanedErr || `pg_restore exited with code ${restoreResult.exitCode}`,
  };
}

/**
 * Builds hardened `docker exec ... psql` arguments for executing read-only SQL via `-c`
 * (never stdin). Because the first `-c` begins with `BEGIN TRANSACTION READ ONLY;`,
 * `psql` sends the string directly to PostgreSQL without parsing backslash meta-commands
 * (`\!`, `\i`, `\copy`), while keeping trailing `--` single-line comments valid.
 */
export function buildReadOnlyPsqlArgs(params: {
  containerId: string;
  user: string;
  password: string;
  sql: string;
  statementTimeoutMs: number;
}): string[] {
  const effectiveStmtTimeout = Math.max(1000, Math.round(params.statementTimeoutMs));
  const pgOptions = `-c default_transaction_read_only=on -c statement_timeout=${effectiveStmtTimeout}`;
  const trimmedSql = params.sql.trim();
  const queryCommand = `BEGIN TRANSACTION READ ONLY;\n${trimmedSql}`;

  return [
    'exec',
    '-e',
    `PGPASSWORD=${params.password}`,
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

async function runReadOnlyPsql(
  container: EphemeralContainer,
  sql: string,
  timeoutMs: number,
  options?: {
    statementTimeoutMs?: number;
    useReadOnlyRole?: boolean;
  },
): Promise<ExecResult> {
  const statementTimeoutMs = Math.min(options?.statementTimeoutMs ?? 30000, timeoutMs);
  const useRo = options?.useReadOnlyRole === true;
  if (useRo && (!container.roUser || !container.roPassword)) {
    throw new Error('Read-only assertion role has not been initialized');
  }

  const args = buildReadOnlyPsqlArgs({
    containerId: container.containerId,
    user: useRo ? (container.roUser as string) : PG_USER,
    password: useRo ? (container.roPassword as string) : container.password,
    sql,
    statementTimeoutMs,
  });

  return runProcess('docker', args, { timeoutMs });
}

/**
 * Provisions a least-privilege non-superuser read-only role inside the ephemeral container
 * for executing user-supplied `--assert-sql` queries. Revokes write/create/temp privileges
 * from PUBLIC so even explicit `BEGIN TRANSACTION READ WRITE` attempts cannot mutate state.
 */
export async function setupReadOnlyAssertionRole(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<void> {
  const roUser = `backupcert_ro_${crypto.randomBytes(4).toString('hex')}`;
  const roPassword = crypto.randomBytes(24).toString('hex');

  const setupSql = `
DO $bc_ro$
DECLARE
  s RECORD;
BEGIN
  EXECUTE format(
    'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L',
    '${roUser}',
    '${roPassword}'
  );

  EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = on', '${roUser}');
  EXECUTE format('REVOKE CREATE, TEMP ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), '${roUser}');

  -- Grant pg_read_all_data where available (PostgreSQL 14+), and also grant explicit
  -- USAGE/SELECT on all non-system schemas and tables (required with NOINHERIT and PG < 14).
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pg_read_all_data') THEN
    EXECUTE format('GRANT pg_read_all_data TO %I', '${roUser}');
  END IF;

  FOR s IN
    SELECT nspname
    FROM pg_namespace
    WHERE nspname NOT IN ('pg_catalog', 'information_schema')
      AND nspname NOT LIKE 'pg_toast%'
      AND nspname NOT LIKE 'pg_temp_%'
  LOOP
    EXECUTE format('REVOKE CREATE ON SCHEMA %I FROM PUBLIC', s.nspname);
    EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA %I FROM PUBLIC', s.nspname);
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, '${roUser}');
    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s.nspname, '${roUser}');
    EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', s.nspname, '${roUser}');
  END LOOP;
END
$bc_ro$;
`;

  const res = await runProcess(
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
      '-v',
      'ON_ERROR_STOP=1',
      '-c',
      setupSql,
    ],
    { timeoutMs },
  );

  if (res.exitCode !== 0) {
    const cleaned = sanitizeStderr(res.stderr, [container.password, roPassword]);
    throw new Error(`Failed to provision least-privilege read-only role: ${cleaned}`);
  }

  container.roUser = roUser;
  container.roPassword = roPassword;
}

export async function queryPostgresVersion(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<string | null> {
  const res = await runReadOnlyPsql(container, 'SELECT version()', timeoutMs, {
    statementTimeoutMs: 10000,
  });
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

export function quotePgIdentifier(ident: string): string {
  if (ident.includes('\0')) {
    throw new Error('PostgreSQL identifier cannot contain NUL byte');
  }
  return `"${ident.replace(/"/g, '""')}"`;
}

export async function inspectRestoredInventory(
  container: EphemeralContainer,
  deadlineMs: number,
): Promise<TableInventoryEntry[]> {
  const fastTimeout = remainingTimeoutMs(deadlineMs);
  const fastRes = await runReadOnlyPsql(container, INVENTORY_WITH_XPATH_SQL, fastTimeout, {
    statementTimeoutMs: fastTimeout,
  });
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

  // Fallback for custom Postgres builds compiled without libxml; uses -c (never stdin)
  // and safe PostgreSQL double-quoted identifiers so weird table names cannot inject commands.
  const metaTimeout = remainingTimeoutMs(deadlineMs);
  const metaRes = await runReadOnlyPsql(container, INVENTORY_METADATA_ONLY_SQL, metaTimeout, {
    statementTimeoutMs: Math.min(30000, metaTimeout),
  });
  if (metaRes.exitCode !== 0) {
    const cleaned = sanitizeStderr(metaRes.stderr, getContainerSecrets(container));
    throw new Error(`Failed to inspect restored database schema: ${cleaned}`);
  }

  const tables = JSON.parse(metaRes.stdout.trim() || '[]') as Array<{
    schema_name: string;
    table_name: string;
    column_count: number;
  }>;

  const entries: TableInventoryEntry[] = [];
  for (const t of tables) {
    const countTimeout = remainingTimeoutMs(deadlineMs);
    const countSql = `SELECT count(*)::bigint FROM ${quotePgIdentifier(t.schema_name)}.${quotePgIdentifier(t.table_name)}`;
    const countRes = await runReadOnlyPsql(container, countSql, countTimeout, {
      statementTimeoutMs: Math.min(30000, countTimeout),
    });
    if (countRes.exitCode !== 0) {
      const cleaned = sanitizeStderr(countRes.stderr, getContainerSecrets(container));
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
    const res = await runReadOnlyPsql(container, spec.sql, timeoutMs, {
      statementTimeoutMs: Math.min(30000, timeoutMs),
      useReadOnlyRole: true,
    });
    if (res.exitCode !== 0) {
      const cleanedErr = sanitizeStderr(res.stderr, getContainerSecrets(container));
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
    });
  } catch {
    // Best-effort cleanup on signal termination
  }
}
