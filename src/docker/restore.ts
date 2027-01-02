import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import {
  BackupFormat,
  RestoreDiagnosticCode,
  RestoreFailureDiagnostic,
  RestoreTool,
} from '../types.js';
import {
  EphemeralContainer,
  PG_DB,
  PG_USER,
  getContainerSecrets,
  remainingTimeoutMs,
  runProcess,
} from './process.js';
import { MAX_HEADER_SCAN_CHARS, parsePgDiagnosticLine, sanitizeStderr } from './stderr-redaction.js';
import {
  finishHashFromHandle,
  formatExpectedEofSentinelLine,
  streamHandleToDocker,
} from './stream.js';

export interface RestoreInvocationSpec {
  tool: RestoreTool;
  flags: readonly string[];
  exitOnError: boolean;
  noOwner: boolean;
  noPrivileges: boolean;
}

/**
 * Single source of truth for restore tool selection and enforced strict/isolated
 * flags so runtime execution and signed compliance provenance can never drift.
 */
export function buildRestoreInvocationSpec(format: BackupFormat): RestoreInvocationSpec {
  if (format === 'plain' || format === 'plain-gz') {
    return {
      tool: 'psql',
      flags: ['-X', '-v', 'ON_ERROR_STOP=1'],
      exitOnError: true,
      noOwner: false,
      noPrivileges: false,
    };
  }
  const formatFlag = format === 'custom' ? '--format=c' : '--format=t';
  return {
    tool: 'pg_restore',
    flags: [formatFlag, '--no-owner', '--no-privileges', '--exit-on-error'],
    exitOnError: true,
    noOwner: true,
    noPrivileges: true,
  };
}

const RESTORE_DIAGNOSTIC_HINTS = new Map<RestoreDiagnosticCode, string>([
  [
    'missing_extension_or_search_path',
    'PostgreSQL could not resolve a required extension, type, function, operator, or access method (often caused by missing extensions in the target --pg-image or pg_dump setting search_path to empty). Use a PostgreSQL image containing the required extensions or verify schema-qualified object references in the dump.',
  ],
  [
    'missing_role_or_ownership',
    'The backup references a source database role or ownership statement that does not exist in the isolated PostgreSQL container (common in plain SQL dumps from managed providers such as AWS RDS, Supabase, or CloudNativePG). Prefer custom-format dumps (pg_dump -Fc) so BackupCert can isolate ownership with --no-owner --no-privileges, or generate plain SQL dumps with --no-owner --no-privileges.',
  ],
  [
    'timescaledb_compressed_hypertable',
    'The backup triggered a TimescaleDB compressed hypertable restore restriction. Use a compatible TimescaleDB target image and follow TimescaleDB backup/restore guidance (for example, pre-restore/post-restore hooks or decompressing chunks before restore).',
  ],
  [
    'pg_version_mismatch',
    'The backup was created by a newer PostgreSQL major version than the target --pg-image container. Re-run backupcert verify with a matching or newer PostgreSQL image via --pg-image.',
  ],
]);

const PG_RESTORE_ARCHIVER_VERSION_RE =
  /^pg_restore:\s{1,4}\[archiver\]\s{1,4}unsupported version \([^)\n]{1,32}\) in file header/i;

const MISSING_EXTENSION_OR_SEARCH_PATH_RES: readonly RegExp[] = [
  /^extension "(?:[^"\n]|""){1,128}" is not available\b/i,
  /^could not open extension control file\b/i,
  /^could not access file "\$libdir\/[^"\n]{1,128}"/i,
  /^type "(?:[^"\n]|""){1,128}" does not exist\b/i,
  /^function [^\n]{1,256} does not exist\b/i,
  /^operator does not exist:/i,
  /^operator class "(?:[^"\n]|""){1,128}" does not exist\b/i,
  /^access method "(?:[^"\n]|""){1,128}" does not exist\b/i,
];

const MISSING_ROLE_OR_OWNERSHIP_RES: readonly RegExp[] = [
  /^role "(?:[^"\n]|""){1,128}" does not exist\b/i,
  /^must be member of role "(?:[^"\n]|""){1,128}"/i,
  /^must be owner of (?:table|relation|schema|sequence|function|procedure|view|materialized view|type|domain|extension|index|trigger|aggregate|language|foreign-data wrapper|server)\b/i,
];

const TIMESCALEDB_COMPRESSED_HYPERTABLE_RES: readonly RegExp[] = [
  /operation not supported on hypertables? that have compression enabled/i,
  /cannot (?:insert|update|delete|modify)[^\n]{0,128}compressed chunk/i,
  /hypertable[^\n]{0,128}compression enabled/i,
];

const PG_VERSION_MISMATCH_RES: readonly RegExp[] = [
  /unsupported version \([^)\n]{1,32}\) in file header/i,
  /^unrecognized configuration parameter "(?:transaction_timeout|idle_session_timeout|default_table_access_method|restrict_key)"/i,
  /invalid command \\restrict/i,
];

const PG_PSQL_INVALID_RESTRICT_RE =
  /^(?:psql:(?:[^\r\n:]{0,256}:\d+:)?\s{0,16}(?:error:\s{0,16})?)?invalid command \\restrict\b/i;

/**
 * Classifies verified PostgreSQL restore failure classes strictly from already-sanitized
 * stderr (`sanitizedStderr`). Emits ONLY static allowlisted codes and static remediation
 * hints — never interpolating raw stderr, identifiers, or row data — and ignores any
 * redacted, DETAIL, CONTEXT, or statement lines so fail-closed PII blocks can never
 * leak or spoof diagnostics.
 */
export function classifyRestoreDiagnostics(sanitizedStderr: string): RestoreFailureDiagnostic[] {
  if (!sanitizedStderr || sanitizedStderr.trim().length === 0) {
    return [];
  }

  const matched = new Set<RestoreDiagnosticCode>();
  const lines = sanitizedStderr.replace(/\r\n?/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (line.length === 0 || line.includes('[REDACTED]')) {
      continue;
    }

    const lineHead = line.slice(0, MAX_HEADER_SCAN_CHARS);
    if (PG_RESTORE_ARCHIVER_VERSION_RE.test(lineHead) || PG_PSQL_INVALID_RESTRICT_RE.test(lineHead)) {
      matched.add('pg_version_mismatch');
      continue;
    }

    const parsed = parsePgDiagnosticLine(line, 'none');
    if (
      parsed.kind !== 'diagnostic' ||
      (parsed.tag !== 'ERROR' && parsed.tag !== 'FATAL' && parsed.tag !== 'PANIC')
    ) {
      continue;
    }

    const bodyWindow = parsed.body.slice(0, MAX_HEADER_SCAN_CHARS);

    if (MISSING_EXTENSION_OR_SEARCH_PATH_RES.some((re) => re.test(bodyWindow))) {
      matched.add('missing_extension_or_search_path');
    }
    if (MISSING_ROLE_OR_OWNERSHIP_RES.some((re) => re.test(bodyWindow))) {
      matched.add('missing_role_or_ownership');
    }
    if (TIMESCALEDB_COMPRESSED_HYPERTABLE_RES.some((re) => re.test(bodyWindow))) {
      matched.add('timescaledb_compressed_hypertable');
    }
    if (PG_VERSION_MISMATCH_RES.some((re) => re.test(bodyWindow))) {
      matched.add('pg_version_mismatch');
    }
  }

  const diagnostics: RestoreFailureDiagnostic[] = [];
  for (const [code, hint] of RESTORE_DIAGNOSTIC_HINTS) {
    if (matched.has(code)) {
      diagnostics.push({ code, hint });
    }
  }
  return diagnostics;
}

export interface RestoreBackupResult {
  success: boolean;
  exitCode: number;
  errorSummary: string | null;
  tool: RestoreTool;
  flags: string[];
  exitOnError: boolean;
  noOwner: boolean;
  noPrivileges: boolean;
  diagnostics: RestoreFailureDiagnostic[];
  sha256: string;
  sizeBytes: number;
}

export const PSQL_RESTRICT_REQUIRED_ERROR_SUMMARY =
  'Plain SQL / .sql.gz restore refused (fail-closed): target --pg-image psql does not support native \\restrict meta-command locking (CVE-2025-8714). Upgrade --pg-image to a patched PostgreSQL release (13.22+, 14.19+, 15.14+, 16.10+, 17.6+, 18+) or use custom/tar dump format (pg_dump -Fc or -Ft) to restore via pg_restore.';

export const PSQL_RESTRICT_REQUIRED_DIAGNOSTIC_HINT =
  'Plain SQL / .sql.gz restores require a patched PostgreSQL --pg-image whose psql binary enforces native \\restrict meta-command locking (CVE-2025-8714: PostgreSQL 13.22+, 14.19+, 15.14+, 16.10+, 17.6+, or 18+). Upgrade --pg-image or switch to custom/tar backup format (pg_dump -Fc or -Ft) so BackupCert restores via pg_restore.';

/**
 * Probes whether the container's `psql` binary enforces native `\restrict` / `\unrestrict`
 * meta-command locking (PostgreSQL 13.22+, 14.19+, 15.14+, 16.10+, 17.6+, 18+, 19+).
 * Verifies that a meta-command inside `\restrict` is actually suppressed before `\unrestrict`.
 */
export async function probePsqlRestrictSupport(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<boolean> {
  const probeKey = `bcprobe${crypto.randomBytes(8).toString('hex')}`;
  const blockedMarker = `bc_blocked_${crypto.randomBytes(6).toString('hex')}`;
  const ackMarker = `bc_ack_${crypto.randomBytes(6).toString('hex')}`;
  const probeScript = `\\restrict ${probeKey}\n\\echo ${blockedMarker}\n\\unrestrict ${probeKey}\n\\echo ${ackMarker}\n`;
  try {
    const res = await runProcess(
      'docker',
      [
        'exec',
        '-i',
        '-u',
        PG_USER,
        '-e',
        'PGPASSWORD',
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
      ],
      {
        timeoutMs: Math.min(10000, timeoutMs),
        env: { PGPASSWORD: container.password },
        stdinText: probeScript,
      },
    );
    return res.exitCode === 0 && res.stdout.trim() === ackMarker;
  } catch {
    return false;
  }
}

export async function restoreBackupIntoContainer(
  container: EphemeralContainer,
  backupSource: string | fsp.FileHandle,
  format: BackupFormat,
  timeoutMs: number,
): Promise<RestoreBackupResult> {
  const spec = buildRestoreInvocationSpec(format);
  const provenance = {
    tool: spec.tool,
    flags: [...spec.flags],
    exitOnError: spec.exitOnError,
    noOwner: spec.noOwner,
    noPrivileges: spec.noPrivileges,
  };

  const ownsHandle = typeof backupSource === 'string';
  let fh: fsp.FileHandle;
  if (ownsHandle) {
    const preStats = await fsp.stat(backupSource);
    if (!preStats.isFile()) {
      throw new Error(`Path is not a regular file: ${backupSource}`);
    }
    const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);
    fh = await fsp.open(backupSource, openFlags);
    const stats = await fh.stat();
    if (!stats.isFile()) {
      await fh.close();
      throw new Error(`Path is not a regular file: ${backupSource}`);
    }
  } else {
    fh = backupSource;
  }

  try {
    const restoreDeadlineMs = performance.now() + timeoutMs;

    if (format === 'plain' || format === 'plain-gz') {
      const supportsRestrict = await probePsqlRestrictSupport(
        container,
        remainingTimeoutMs(restoreDeadlineMs),
      );
      if (!supportsRestrict) {
        // Fail closed on unpatched PostgreSQL images lacking native psql \restrict
        // protection (CVE-2025-8714). Never spawn psql against untrusted plain SQL
        // without kernel/client-enforced \restrict locking; still hash the already-open
        // handle so the signed failure report records the exact backup SHA-256 and size.
        const digest = await finishHashFromHandle(fh, crypto.createHash('sha256'), 0);
        return {
          success: false,
          exitCode: 1,
          errorSummary: PSQL_RESTRICT_REQUIRED_ERROR_SUMMARY,
          ...provenance,
          diagnostics: [
            {
              code: 'pg_version_mismatch',
              hint: PSQL_RESTRICT_REQUIRED_DIAGNOSTIC_HINT,
            },
          ],
          sha256: digest.sha256,
          sizeBytes: digest.sizeBytes,
        };
      }

      const eofSentinel = `backupcert_eof_${crypto.randomBytes(16).toString('hex')}`;
      const expectedEofLine = formatExpectedEofSentinelLine(eofSentinel);
      // Native psql \restrict locks out all backslash meta-commands inside the untrusted stream,
      // and DISCARD ALL; + EOF sentinel are delivered out-of-band via `-f - -c ...` so the
      // sentinel NEVER enters untrusted stdin. `-f -` flushes any pending trailing SQL statement
      // automatically at EOF without emitting a bare `;` (which would otherwise make psql
      // re-execute a preceding COPY ... FROM stdin; statement). Unterminated COPY/quotes/comments
      // leave \restrict active so the trailing `-c \echo` fails closed, and `-c DISCARD ALL;`
      // fails inside any open transaction.
      const restrictKey = crypto.randomBytes(16).toString('hex');
      const eofPrefix = Buffer.from(`\\restrict ${restrictKey}\n`, 'utf8');
      const eofTrailer = Buffer.from(`\n\\unrestrict ${restrictKey}\n`, 'utf8');
      const dockerArgs: string[] = [
        'exec',
        '-i',
        '-u',
        PG_USER,
        '-e',
        'PGPASSWORD',
        container.containerId,
        spec.tool,
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
        ...spec.flags,
        '-f',
        '-',
        '-c',
        'DISCARD ALL;',
        '-c',
        `\\echo ${eofSentinel} :ON_ERROR_STOP`,
      ];

      const res = await streamHandleToDocker(fh, dockerArgs, {
        env: { PGPASSWORD: container.password },
        gzipped: format === 'plain-gz',
        eofPrefix,
        eofTrailer,
        expectedEofLine,
        plainSqlGuard: { supersedePgDumpRestrict: true },
        failOnStderrPgError: true,
        timeoutMs: remainingTimeoutMs(restoreDeadlineMs),
        timeoutLabel: 'Database restore',
      });
      if (res.exitCode === 0 && (res.sizeBytes === 0 || res.outputBytes === 0)) {
        return {
          success: false,
          exitCode: 1,
          errorSummary:
            format === 'plain-gz'
              ? 'Gzipped SQL backup decompressed to 0 bytes (empty payload)'
              : 'Backup file is empty (0 bytes)',
          ...provenance,
          diagnostics: [],
          sha256: res.sha256,
          sizeBytes: res.sizeBytes,
        };
      }
      const cleanedErr = sanitizeStderr(res.stderr, getContainerSecrets(container), {
        truncated: res.stderrTruncated,
      });
      const failed = res.exitCode !== 0;
      return {
        success: !failed,
        exitCode: res.exitCode,
        errorSummary: failed ? cleanedErr || `psql exited with code ${res.exitCode}` : null,
        ...provenance,
        diagnostics: failed ? classifyRestoreDiagnostics(cleanedErr) : [],
        sha256: res.sha256,
        sizeBytes: res.sizeBytes,
      };
    }

    // Custom (.dump) or Tar (.tar): stream bytes directly from the opened FileHandle into
    // the container while computing SHA-256 on the exact bytes transferred (eliminating TOCTOU),
    // and verify the on-disk byte count inside the container matches copyRes.sizeBytes.
    const containerBackupPath = format === 'custom' ? '/tmp/backupcert.dump' : '/tmp/backupcert.tar';
    const copyRes = await streamHandleToDocker(
      fh,
      [
        'exec',
        '-i',
        '-u',
        PG_USER,
        container.containerId,
        'sh',
        '-c',
        'cat > "$1" && wc -c < "$1"',
        '_',
        containerBackupPath,
      ],
      {
        gzipped: false,
        validateTarFrames: format === 'tar',
        timeoutMs: remainingTimeoutMs(restoreDeadlineMs),
        timeoutLabel: 'Backup transfer into container',
      },
    );
    if (copyRes.exitCode !== 0) {
      const cleanedErr = sanitizeStderr(copyRes.stderr, getContainerSecrets(container), {
        truncated: copyRes.stderrTruncated,
      });
      return {
        success: false,
        exitCode: copyRes.exitCode,
        errorSummary: `Failed to transfer backup into container: ${cleanedErr}`,
        ...provenance,
        diagnostics: [],
        sha256: copyRes.sha256,
        sizeBytes: copyRes.sizeBytes,
      };
    }
    if (copyRes.sizeBytes === 0) {
      return {
        success: false,
        exitCode: 1,
        errorSummary: 'Backup file is empty (0 bytes)',
        ...provenance,
        diagnostics: [],
        sha256: copyRes.sha256,
        sizeBytes: 0,
      };
    }
    const transferredBytesRaw = copyRes.stdout.trim();
    const transferredBytes = /^\d+$/.test(transferredBytesRaw) ? Number(transferredBytesRaw) : NaN;
    if (!Number.isSafeInteger(transferredBytes) || transferredBytes !== copyRes.sizeBytes) {
      const observedDisplay = Number.isSafeInteger(transferredBytes)
        ? `${transferredBytes} bytes`
        : 'unparseable byte count';
      return {
        success: false,
        exitCode: 1,
        errorSummary: `Backup transfer size mismatch inside container (expected ${copyRes.sizeBytes} bytes, observed ${observedDisplay})`,
        ...provenance,
        diagnostics: [],
        sha256: copyRes.sha256,
        sizeBytes: copyRes.sizeBytes,
      };
    }

    const restoreResult = await runProcess(
      'docker',
      [
        'exec',
        '-u',
        PG_USER,
        '-e',
        'PGPASSWORD',
        container.containerId,
        spec.tool,
        '-h',
        '127.0.0.1',
        '-U',
        PG_USER,
        '-d',
        PG_DB,
        ...spec.flags,
        containerBackupPath,
      ],
      {
        timeoutMs: remainingTimeoutMs(restoreDeadlineMs),
        env: { PGPASSWORD: container.password },
      },
    );

    const cleanedErr = sanitizeStderr(restoreResult.stderr, getContainerSecrets(container), {
      truncated: restoreResult.stderrTruncated,
    });
    const failed = restoreResult.exitCode !== 0;
    return {
      success: !failed,
      exitCode: restoreResult.exitCode,
      errorSummary: failed
        ? cleanedErr || `pg_restore exited with code ${restoreResult.exitCode}`
        : null,
      ...provenance,
      diagnostics: failed ? classifyRestoreDiagnostics(cleanedErr) : [],
      sha256: copyRes.sha256,
      sizeBytes: copyRes.sizeBytes,
    };
  } finally {
    if (ownsHandle) {
      await fh.close();
    }
  }
}
