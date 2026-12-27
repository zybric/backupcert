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

const PG_SEVERITY_TAG_RE =
  /^(ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DETAIL|HINT|CONTEXT):\s{0,16}/i;
const PG_STMT_TAG_RE = /^(LINE\s{1,8}\d{1,10}|STATEMENT|QUERY|Command was):/i;
const PG_TOOL_PREFIX_RE = /^(?:psql|pg_restore):/i;
const PG_COPY_TAG_HEADER_RE = /^COPY\s{1,8}(?:\d{1,20}|["a-zA-Z_][\w."]{0,128})(?:\s|$)/;

const MAX_HEADER_SCAN_CHARS = 512;
const MAX_HEADER_COLONS = 8;
const MAX_BODY_PREFIX_CHARS = 256;
const MAX_DETAIL_SUFFIX_TAIL_CHARS = 256;

const FAILING_ROW_PREFIX_RE = /^(?:Partition key of the\s{1,8})?Failing row contains\s{0,8}\(/i;
const DETAIL_KEY_START_RE = /^Key\s{1,8}\(/i;
const DETAIL_KEY_SAFE_SUFFIX_RE =
  /\)\s{1,8}(already exists\.?|is not present in table "(?:[^"\n]|""){1,128}"\.?|is still referenced from table "(?:[^"\n]|""){1,128}"\.?)$/i;
const CONTEXT_COPY_PREFIX_RE =
  /^COPY\s{1,8}[^:\n]{1,256},\s{0,8}line\s{1,8}\d{1,12}(?:,\s{0,8}column\s{1,8}[^:\n]{1,128})?:\s{0,8}/i;

// Anchored, bounded prefixes for PostgreSQL messages whose trailing double-quoted literal echoes user data.
// Each regex is evaluated only on the first MAX_BODY_PREFIX_CHARS of the message body (strictly O(1)).
const PG_TRAILING_QUOTED_PREFIX_RES: readonly RegExp[] = [
  /^invalid input syntax for(?:\s{1,4}type)?\s{1,4}[^:\n]{1,128}:\s{0,8}"/i,
  /^invalid input value for enum\s{1,4}[^:\n]{1,128}:\s{0,8}"/i,
  /^(?:date\/time(?:\s{1,4}field)?|timestamp|time|interval)\s{1,4}(?:value\s{1,4})?out of range:\s{0,8}"/i,
  /^malformed\s{1,4}(?:array|record|range|multirange)\s{1,4}literal:\s{0,8}"/i,
  /^value too long for type\s{1,4}[^:\n]{1,128}:\s{0,8}"/i,
  /^syntax error in\s{1,4}(?:tsquery|tsvector):\s{0,8}"/i,
  /^invalid\s{1,4}(?:cidr|inet|mask length|macaddr8?|uuid|bytea|json|xml|money|bit|numeric|integer|boolean)\s{1,4}(?:value|syntax|literal|input):\s{0,8}"/i,
  /^invalid\s{1,4}(?:hexadecimal|octal|binary)\s{1,4}digit:\s{0,8}"/i,
  /^invalid value for parameter\s{1,4}"[^"\n]{1,128}":\s{0,8}"/i,
  /^Expected\s{1,4}(?:[^,\n]{1,128}|","),\s{0,4}but found\s{1,4}"/i,
  /^(?:syntax error|trailing junk after [^:\n]{1,128}|unterminated quoted (?:string|identifier))\s{1,4}at or near\s{1,4}"/i,
  /^(?:unrecognized|invalid)\s{1,4}unit\s{1,4}"/i,
];

// Anchored prefixes for PostgreSQL messages where a double-quoted user literal precedes a fixed clause.
// Suffix matching uses linear lastIndexOf() so embedded quotes and long lines remain O(N) with zero ReDoS.
const PG_INLINE_QUOTED_PATTERNS: ReadonlyArray<{
  prefixRe: RegExp;
  suffixNeedles: readonly string[];
  detailOnly?: boolean;
}> = [
  {
    prefixRe: /^invalid value\s{1,4}"/i,
    suffixNeedles: ['" for '],
  },
  {
    prefixRe: /^value\s{1,4}"/i,
    suffixNeedles: ['" is out of range for type', '" is too long for type'],
  },
  {
    prefixRe: /^time zone\s{1,4}"/i,
    suffixNeedles: ['" not recognized'],
  },
  {
    prefixRe: /^Token\s{1,4}"/i,
    suffixNeedles: ['" is invalid'],
    detailOnly: true,
  },
  {
    prefixRe: /^Character\s{1,4}"/i,
    suffixNeedles: ['" must be escaped'],
    detailOnly: true,
  },
];

type ParsedPgLine =
  | { kind: 'stmt'; header: string }
  | { kind: 'diagnostic'; prefix: string; tag: string; body: string }
  | { kind: 'copy_tag' }
  | { kind: 'other' };

function parsePgDiagnosticLine(originalLine: string): ParsedPgLine {
  const trimmedStart = originalLine.trimStart();
  const leadingWsLen = originalLine.length - trimmedStart.length;
  const head = trimmedStart.slice(0, MAX_HEADER_SCAN_CHARS);

  const stmtMatch = PG_STMT_TAG_RE.exec(head);
  if (stmtMatch) {
    return { kind: 'stmt', header: stmtMatch[0] };
  }

  const sevMatch = PG_SEVERITY_TAG_RE.exec(head);
  if (sevMatch) {
    const tag = (sevMatch[1] ?? '').toUpperCase();
    const prefixEnd = leadingWsLen + sevMatch[0].length;
    return {
      kind: 'diagnostic',
      prefix: originalLine.slice(0, prefixEnd),
      tag,
      body: originalLine.slice(prefixEnd),
    };
  }

  if (PG_TOOL_PREFIX_RE.test(head)) {
    let fallback: { prefixEnd: number; tag: string } | null = null;
    let searchFrom = head.indexOf(':');
    let colonsSeen = 0;

    while (searchFrom !== -1 && colonsSeen < MAX_HEADER_COLONS) {
      colonsSeen++;
      let afterColon = searchFrom + 1;
      while (afterColon < head.length && (head[afterColon] === ' ' || head[afterColon] === '\t')) {
        afterColon++;
      }
      const sub = head.slice(afterColon);

      const nestedStmt = PG_STMT_TAG_RE.exec(sub);
      if (nestedStmt) {
        return { kind: 'stmt', header: head.slice(0, afterColon + nestedStmt[0].length) };
      }

      const nestedSev = PG_SEVERITY_TAG_RE.exec(sub);
      if (nestedSev) {
        const rawTag = nestedSev[1] ?? '';
        const upperTag = rawTag.toUpperCase();
        const prefixEnd = leadingWsLen + afterColon + nestedSev[0].length;
        // Prefer an inner uppercase PostgreSQL severity tag (e.g. `pg_restore: error: ...: ERROR: ...`)
        if (rawTag === upperTag) {
          return {
            kind: 'diagnostic',
            prefix: originalLine.slice(0, prefixEnd),
            tag: upperTag,
            body: originalLine.slice(prefixEnd),
          };
        }
        if (!fallback) {
          fallback = { prefixEnd, tag: upperTag };
        }
      }

      searchFrom = head.indexOf(':', afterColon);
    }

    if (fallback) {
      return {
        kind: 'diagnostic',
        prefix: originalLine.slice(0, fallback.prefixEnd),
        tag: fallback.tag,
        body: originalLine.slice(fallback.prefixEnd),
      };
    }

    const firstColon = head.indexOf(':');
    const prefixEnd = leadingWsLen + firstColon + 1;
    return {
      kind: 'diagnostic',
      prefix: originalLine.slice(0, prefixEnd),
      tag: 'TOOL',
      body: originalLine.slice(prefixEnd),
    };
  }

  if (PG_COPY_TAG_HEADER_RE.test(head)) {
    return { kind: 'copy_tag' };
  }

  return { kind: 'other' };
}

function findInlineTagSplit(
  originalLine: string,
): { prefix: string; tag: string; body: string } | null {
  const scanHead = originalLine.slice(0, MAX_HEADER_SCAN_CHARS);
  const upperHead = scanHead.toUpperCase();

  for (const tag of ['DETAIL', 'CONTEXT', 'ERROR'] as const) {
    const marker = `${tag}:`;
    let pos = upperHead.indexOf(marker);
    while (pos !== -1) {
      const prevChar = pos > 0 ? scanHead[pos - 1] : ' ';
      if (prevChar === ' ' || prevChar === '\t' || prevChar === ':') {
        let after = pos + marker.length;
        while (after < scanHead.length && (scanHead[after] === ' ' || scanHead[after] === '\t')) {
          after++;
        }
        return {
          prefix: originalLine.slice(0, after),
          tag,
          body: originalLine.slice(after),
        };
      }
      pos = upperHead.indexOf(marker, pos + marker.length);
    }
  }
  return null;
}

function redactDiagnosticBody(
  prefix: string,
  tag: string,
  body: string,
): {
  line: string;
  enterRedactedBlock: boolean;
} {
  const bodyHead = body.slice(0, MAX_BODY_PREFIX_CHARS);

  if (tag === 'DETAIL') {
    // Redact DETAIL: [Partition key of the] Failing row contains (... (single-line or multiline)
    const failingMatch = FAILING_ROW_PREFIX_RE.exec(bodyHead);
    if (failingMatch) {
      const beforeParen = bodyHead.slice(0, failingMatch[0].length - 1);
      return {
        line: `${prefix}${beforeParen}([REDACTED]).`,
        enterRedactedBlock: true,
      };
    }

    // Redact DETAIL: Key (col1, col2)=(raw_value... (single-line or multiline) linearly via indexOf(')=(')
    if (DETAIL_KEY_START_RE.test(bodyHead)) {
      const eqParenIdx = body.indexOf(')=(');
      if (eqParenIdx !== -1) {
        const keyPrefix = body.slice(0, eqParenIdx + 2);
        const rest = body.slice(eqParenIdx + 3);
        const trimmedRest = rest.trimEnd();
        const tail =
          trimmedRest.length > MAX_DETAIL_SUFFIX_TAIL_CHARS
            ? trimmedRest.slice(trimmedRest.length - MAX_DETAIL_SUFFIX_TAIL_CHARS)
            : trimmedRest;
        const safeSuffixMatch = DETAIL_KEY_SAFE_SUFFIX_RE.exec(tail);
        if (safeSuffixMatch) {
          return {
            line: `${prefix}${keyPrefix}([REDACTED]) ${safeSuffixMatch[1]}`,
            enterRedactedBlock: true,
          };
        }
        if (rest.toLowerCase().includes(') conflicts')) {
          return {
            line: `${prefix}${keyPrefix}([REDACTED]) conflicts with existing key ([REDACTED]).`,
            enterRedactedBlock: true,
          };
        }
        return {
          line: `${prefix}${keyPrefix}([REDACTED])`,
          enterRedactedBlock: true,
        };
      }
    }
  }

  // Redact CONTEXT: COPY <table>, line N[, column <col>]: <raw row payload>
  if (tag === 'CONTEXT' && /^COPY\s/i.test(bodyHead)) {
    const copyScan = body.slice(0, MAX_HEADER_SCAN_CHARS);
    const copyMatch = CONTEXT_COPY_PREFIX_RE.exec(copyScan);
    if (copyMatch) {
      return {
        line: `${prefix}${copyMatch[0]}[REDACTED]`,
        enterRedactedBlock: true,
      };
    }
    return {
      line: `${prefix}${body}`,
      enterRedactedBlock: true,
    };
  }

  // Redact PostgreSQL trailing double-quoted value literals (single-line or multiline, even with embedded quotes).
  // Always enterRedactedBlock=true so multiline continuations after embedded quotes are dropped until the next header.
  for (const prefixRe of PG_TRAILING_QUOTED_PREFIX_RES) {
    const m = prefixRe.exec(bodyHead);
    if (m) {
      const literalPrefix = bodyHead.slice(0, m[0].length - 1);
      const trailingDot = body.trimEnd().endsWith('".') ? '.' : '';
      return {
        line: `${prefix}${literalPrefix}"[REDACTED]"${trailingDot}`,
        enterRedactedBlock: true,
      };
    }
  }

  // Redact PostgreSQL mid-sentence double-quoted value literals linearly via lastIndexOf().
  // When the expected trailing clause is absent (multiline value), redact to EOL regardless of embedded quotes.
  for (const pattern of PG_INLINE_QUOTED_PATTERNS) {
    if (pattern.detailOnly && tag !== 'DETAIL') {
      continue;
    }
    const m = pattern.prefixRe.exec(bodyHead);
    if (m) {
      const openQuoteIdx = m[0].length - 1;
      const literalPrefix = bodyHead.slice(0, openQuoteIdx);
      const afterOpenQuote = body.slice(openQuoteIdx + 1);
      let suffixStartIdx = -1;

      if (afterOpenQuote.includes('"')) {
        const lowerAfter = afterOpenQuote.toLowerCase();
        for (const needle of pattern.suffixNeedles) {
          const idx = lowerAfter.lastIndexOf(needle);
          if (idx > suffixStartIdx) {
            suffixStartIdx = idx;
          }
        }
      }

      if (suffixStartIdx !== -1) {
        const suffix = afterOpenQuote.slice(suffixStartIdx + 1);
        return {
          line: `${prefix}${literalPrefix}"[REDACTED]"${suffix}`,
          enterRedactedBlock: true,
        };
      }

      return {
        line: `${prefix}${literalPrefix}"[REDACTED]"`,
        enterRedactedBlock: true,
      };
    }
  }

  return { line: `${prefix}${body}`, enterRedactedBlock: false };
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
    const parsed = parsePgDiagnosticLine(originalLine);

    if (parsed.kind === 'stmt') {
      sanitizedLines.push(`${parsed.header} [REDACTED]`);
      inRedactedBlock = true;
      continue;
    }

    if (parsed.kind === 'diagnostic') {
      const redacted = redactDiagnosticBody(parsed.prefix, parsed.tag, parsed.body);
      inRedactedBlock = redacted.enterRedactedBlock;
      sanitizedLines.push(redacted.line);
      continue;
    }

    if (parsed.kind === 'copy_tag') {
      inRedactedBlock = false;
      sanitizedLines.push(originalLine);
      continue;
    }

    // Drop continuation lines belonging to a redacted DETAIL / STATEMENT / LINE / Command / COPY / literal block
    if (inRedactedBlock) {
      continue;
    }

    // Redact standalone inline diagnostic fragments if prefixed unexpectedly
    const inlineSplit = findInlineTagSplit(originalLine);
    if (inlineSplit) {
      const redacted = redactDiagnosticBody(inlineSplit.prefix, inlineSplit.tag, inlineSplit.body);
      inRedactedBlock = redacted.enterRedactedBlock;
      sanitizedLines.push(redacted.line);
      continue;
    }

    sanitizedLines.push(originalLine);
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
