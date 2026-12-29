import { parseRowAssertion, parseSqlAssertion } from './assertions.js';
import { isValidDockerImageRef } from './sanitize.js';
import {
  DEFAULT_FRAMEWORKS,
  DEFAULT_OUT_DIR,
  DEFAULT_PG_IMAGE,
  DEFAULT_TIMEOUT_SECONDS,
  FormatOption,
  RowAssertionSpec,
  SqlAssertionSpec,
} from './types.js';

export class CliUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CliUsageError';
  }
}

export interface KeygenOptions {
  command: 'keygen';
  outDir: string;
  name: string;
  force: boolean;
}

export interface VerifyOptions {
  command: 'verify';
  backupFile: string;
  pgImage: string;
  format: FormatOption;
  rowAssertions: RowAssertionSpec[];
  sqlAssertions: SqlAssertionSpec[];
  rtoTargetSeconds: number | null;
  keyPath: string | null;
  outDir: string;
  frameworks: string[];
  label: string | null;
  timeoutSeconds: number;
  json: boolean;
  keepContainer: boolean;
}

export interface VerifySigOptions {
  command: 'verify-sig';
  reportPath: string;
  pubkeyPath: string | null;
  json: boolean;
}

export interface HelpOptions {
  command: 'help';
  topic: 'root' | 'keygen' | 'verify' | 'verify-sig';
}

export interface VersionOptions {
  command: 'version';
}

export type ParsedCommand =
  | KeygenOptions
  | VerifyOptions
  | VerifySigOptions
  | HelpOptions
  | VersionOptions;

const VALID_FORMATS = new Set<FormatOption>(['auto', 'custom', 'tar', 'plain', 'plain-gz']);
const SAFE_KEY_PREFIX = /^[a-zA-Z0-9._][a-zA-Z0-9._-]*$/;
const STRICT_DECIMAL_NUMBER_RE = /^(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/;
// Max timeout that fits within Node.js 32-bit signed setTimeout limit (2_147_483_647 ms).
export const MAX_TIMEOUT_SECONDS = 2_147_483;

function consumeValue(
  argv: string[],
  index: number,
  flag: string,
  inlineValue: string | undefined,
): { value: string; nextIndex: number } {
  if (inlineValue !== undefined) {
    if (inlineValue.length === 0) {
      throw new CliUsageError(`Flag ${flag} requires a non-empty value`);
    }
    return { value: inlineValue, nextIndex: index };
  }
  const next = argv[index + 1];
  if (next === undefined || next.startsWith('--') || next === '-h') {
    throw new CliUsageError(`Flag ${flag} requires a value`);
  }
  if (next.length === 0) {
    throw new CliUsageError(`Flag ${flag} requires a non-empty value`);
  }
  return { value: next, nextIndex: index + 1 };
}

function assertNonBlankPath(value: string, flag: string): string {
  if (value.trim().length === 0) {
    throw new CliUsageError(`Flag ${flag} requires a non-empty value`);
  }
  return value;
}

function splitFlag(token: string): { flag: string; inlineValue: string | undefined } {
  const eqIdx = token.indexOf('=');
  if (eqIdx === -1) {
    return { flag: token, inlineValue: undefined };
  }
  return {
    flag: token.slice(0, eqIdx),
    inlineValue: token.slice(eqIdx + 1),
  };
}

function parseKeygenArgs(argv: string[]): KeygenOptions | HelpOptions {
  let outDir = '.';
  let name = 'backupcert';
  let force = false;
  let endOfOptions = false;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i] ?? '';
    if (!endOfOptions && token === '--') {
      endOfOptions = true;
      continue;
    }
    if (!endOfOptions && (token === '--help' || token === '-h')) {
      return { command: 'help', topic: 'keygen' };
    }
    if (endOfOptions) {
      throw new CliUsageError(`Unexpected positional argument for keygen: "${token}"`);
    }
    const { flag, inlineValue } = splitFlag(token);
    switch (flag) {
      case '--out-dir': {
        const res = consumeValue(argv, i, flag, inlineValue);
        outDir = assertNonBlankPath(res.value, flag);
        i = res.nextIndex;
        break;
      }
      case '--name': {
        const res = consumeValue(argv, i, flag, inlineValue);
        name = res.value;
        i = res.nextIndex;
        break;
      }
      case '--force': {
        if (inlineValue !== undefined) {
          throw new CliUsageError('Flag --force does not accept a value');
        }
        force = true;
        break;
      }
      default:
        throw new CliUsageError(`Unknown argument for keygen: "${token}"`);
    }
  }

  if (!SAFE_KEY_PREFIX.test(name) || name === '.' || name === '..') {
    throw new CliUsageError(
      `Invalid --name "${name}". Use only letters, numbers, dots, hyphens, and underscores (must not start with "-" or contain path separators).`,
    );
  }

  return {
    command: 'keygen',
    outDir,
    name,
    force,
  };
}

function parseVerifyArgs(argv: string[]): VerifyOptions | HelpOptions {
  let backupFile: string | null = null;
  let pgImage = DEFAULT_PG_IMAGE;
  let format: FormatOption = 'auto';
  const rowAssertions: RowAssertionSpec[] = [];
  const sqlAssertions: SqlAssertionSpec[] = [];
  let rtoTargetSeconds: number | null = null;
  let keyPath: string | null = null;
  let outDir = DEFAULT_OUT_DIR;
  let frameworks: string[] = [...DEFAULT_FRAMEWORKS];
  let label: string | null = null;
  let timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;
  let json = false;
  let keepContainer = false;

  let endOfOptions = false;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i] ?? '';
    if (!endOfOptions && token === '--') {
      endOfOptions = true;
      continue;
    }

    if (!endOfOptions && (token === '--help' || token === '-h')) {
      return { command: 'help', topic: 'verify' };
    }

    if (endOfOptions || !token.startsWith('-')) {
      if (backupFile !== null) {
        throw new CliUsageError(`Unexpected extra positional argument "${token}"`);
      }
      backupFile = token;
      continue;
    }

    const { flag, inlineValue } = splitFlag(token);
    switch (flag) {
      case '--pg-image': {
        const res = consumeValue(argv, i, flag, inlineValue);
        if (!isValidDockerImageRef(res.value)) {
          throw new CliUsageError(
            `Invalid --pg-image "${res.value}". Image name must not be empty, start with "-", or contain whitespace, control, or BiDi characters.`,
          );
        }
        pgImage = res.value.trim();
        i = res.nextIndex;
        break;
      }
      case '--format': {
        const res = consumeValue(argv, i, flag, inlineValue);
        const val = res.value as FormatOption;
        if (!VALID_FORMATS.has(val)) {
          throw new CliUsageError(
            `Invalid --format "${res.value}". Expected one of: auto, custom, tar, plain, plain-gz`,
          );
        }
        format = val;
        i = res.nextIndex;
        break;
      }
      case '--assert-rows': {
        const res = consumeValue(argv, i, flag, inlineValue);
        rowAssertions.push(parseRowAssertion(res.value));
        i = res.nextIndex;
        break;
      }
      case '--assert-sql': {
        const res = consumeValue(argv, i, flag, inlineValue);
        sqlAssertions.push(parseSqlAssertion(res.value));
        i = res.nextIndex;
        break;
      }
      case '--rto-target-seconds': {
        if (rtoTargetSeconds !== null) {
          throw new CliUsageError('Flag --rto-target-seconds may only be specified once');
        }
        const res = consumeValue(argv, i, flag, inlineValue);
        if (!STRICT_DECIMAL_NUMBER_RE.test(res.value)) {
          throw new CliUsageError(
            `Invalid --rto-target-seconds "${res.value}". Must be a positive decimal number resolving to at least 1 ms within safe integer bounds.`,
          );
        }
        const parsed = Number(res.value);
        const rtoTargetMs = Math.round(parsed * 1000);
        if (
          !Number.isFinite(parsed) ||
          parsed <= 0 ||
          !Number.isSafeInteger(rtoTargetMs) ||
          rtoTargetMs < 1
        ) {
          throw new CliUsageError(
            `Invalid --rto-target-seconds "${res.value}". Must be a positive decimal number resolving to at least 1 ms within safe integer bounds.`,
          );
        }
        rtoTargetSeconds = parsed;
        i = res.nextIndex;
        break;
      }
      case '--key': {
        if (keyPath !== null) {
          throw new CliUsageError('Flag --key may only be specified once');
        }
        const res = consumeValue(argv, i, flag, inlineValue);
        keyPath = assertNonBlankPath(res.value, flag);
        i = res.nextIndex;
        break;
      }
      case '--out-dir': {
        const res = consumeValue(argv, i, flag, inlineValue);
        outDir = assertNonBlankPath(res.value, flag);
        i = res.nextIndex;
        break;
      }
      case '--frameworks': {
        const res = consumeValue(argv, i, flag, inlineValue);
        const list = res.value
          .split(',')
          .map((item) => item.trim())
          .filter((item) => item.length > 0);
        if (list.length === 0) {
          throw new CliUsageError('--frameworks must contain at least one framework identifier');
        }
        frameworks = list;
        i = res.nextIndex;
        break;
      }
      case '--label': {
        const res = consumeValue(argv, i, flag, inlineValue);
        label = res.value.trim();
        if (!label) {
          throw new CliUsageError('--label must not be empty');
        }
        i = res.nextIndex;
        break;
      }
      case '--timeout': {
        const res = consumeValue(argv, i, flag, inlineValue);
        if (!/^\d+$/.test(res.value)) {
          throw new CliUsageError(`Invalid --timeout "${res.value}". Must be a positive integer (seconds).`);
        }
        const parsed = Number(res.value);
        if (!Number.isSafeInteger(parsed) || parsed <= 0 || parsed > MAX_TIMEOUT_SECONDS) {
          throw new CliUsageError(
            `Invalid --timeout "${res.value}". Must be an integer between 1 and ${MAX_TIMEOUT_SECONDS} seconds.`,
          );
        }
        timeoutSeconds = parsed;
        i = res.nextIndex;
        break;
      }
      case '--json': {
        if (inlineValue !== undefined) {
          throw new CliUsageError('Flag --json does not accept a value');
        }
        json = true;
        break;
      }
      case '--keep-container': {
        if (inlineValue !== undefined) {
          throw new CliUsageError('Flag --keep-container does not accept a value');
        }
        keepContainer = true;
        break;
      }
      default:
        throw new CliUsageError(`Unknown flag for verify: "${token}"`);
    }
  }

  if (!backupFile) {
    throw new CliUsageError('Missing required <backup-file> argument for verify');
  }

  return {
    command: 'verify',
    backupFile,
    pgImage,
    format,
    rowAssertions,
    sqlAssertions,
    rtoTargetSeconds,
    keyPath,
    outDir,
    frameworks,
    label,
    timeoutSeconds,
    json,
    keepContainer,
  };
}

function parseVerifySigArgs(argv: string[]): VerifySigOptions | HelpOptions {
  let reportPath: string | null = null;
  let pubkeyPath: string | null = null;
  let json = false;
  let endOfOptions = false;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i] ?? '';
    if (!endOfOptions && token === '--') {
      endOfOptions = true;
      continue;
    }

    if (!endOfOptions && (token === '--help' || token === '-h')) {
      return { command: 'help', topic: 'verify-sig' };
    }

    if (endOfOptions || !token.startsWith('-')) {
      if (reportPath !== null) {
        throw new CliUsageError(`Unexpected extra positional argument "${token}"`);
      }
      reportPath = token;
      continue;
    }

    const { flag, inlineValue } = splitFlag(token);
    switch (flag) {
      case '--pubkey': {
        if (pubkeyPath !== null) {
          throw new CliUsageError('Flag --pubkey may only be specified once');
        }
        const res = consumeValue(argv, i, flag, inlineValue);
        pubkeyPath = assertNonBlankPath(res.value, flag);
        i = res.nextIndex;
        break;
      }
      case '--json': {
        if (inlineValue !== undefined) {
          throw new CliUsageError('Flag --json does not accept a value');
        }
        json = true;
        break;
      }
      default:
        throw new CliUsageError(`Unknown flag for verify-sig: "${token}"`);
    }
  }

  if (!reportPath) {
    throw new CliUsageError('Missing required <report.json> argument for verify-sig');
  }

  return {
    command: 'verify-sig',
    reportPath,
    pubkeyPath,
    json,
  };
}

export function parseCliArgs(argv: string[]): ParsedCommand {
  if (argv.length === 0) {
    return { command: 'help', topic: 'root' };
  }

  const first = argv[0] ?? '';
  if (first === '--help' || first === '-h' || first === 'help') {
    const topicArg = argv[1];
    if (topicArg === 'keygen' || topicArg === 'verify' || topicArg === 'verify-sig') {
      return { command: 'help', topic: topicArg };
    }
    return { command: 'help', topic: 'root' };
  }

  if (first === '--version' || first === '-v') {
    return { command: 'version' };
  }

  const rest = argv.slice(1);
  switch (first) {
    case 'keygen':
      return parseKeygenArgs(rest);
    case 'verify':
      return parseVerifyArgs(rest);
    case 'verify-sig':
      return parseVerifySigArgs(rest);
    default:
      throw new CliUsageError(`Unknown command "${first}". Run "backupcert --help" for usage.`);
  }
}

export function formatHelpText(topic: 'root' | 'keygen' | 'verify' | 'verify-sig'): string {
  switch (topic) {
    case 'keygen':
      return [
        'Usage: backupcert keygen [options]',
        '',
        'Generate an Ed25519 signing keypair for BackupCert evidence reports.',
        '',
        'Options:',
        '  --out-dir <dir>    Directory to write keys (default: .)',
        '  --name <prefix>    Filename prefix for <prefix>.key and <prefix>.pub (default: backupcert)',
        '  --force            Overwrite existing key files if present',
        '  -h, --help         Show this help message',
      ].join('\n');

    case 'verify':
      return [
        'Usage: backupcert verify <backup-file> [options]',
        '',
        'Restore a PostgreSQL backup inside an ephemeral --network none Docker container,',
        'run structural and SQL assertions, measure RTO, destroy the container, and emit',
        'an Ed25519-signed compliance evidence bundle.',
        '',
        'Options:',
        `  --pg-image <image>                     PostgreSQL Docker image (default: ${DEFAULT_PG_IMAGE})`,
        '  --format <auto|custom|tar|plain|plain-gz>  Backup format (default: auto)',
        '  --assert-rows <spec>                   Row count assertion: [schema.]table(>=|==|>|<=|<)count (repeatable)',
        '  --assert-sql <name=sql>                Read-only SQL assertion (repeatable)',
        '  --rto-target-seconds <seconds>         Maximum allowed total RTO in seconds (> 0)',
        '  --key <path>                           Ed25519 private key PEM (omit to generate ephemeral keypair)',
        `  --out-dir <dir>                        Output directory for evidence reports (default: ${DEFAULT_OUT_DIR})`,
        `  --frameworks <csv>                     Compliance tags (default: ${DEFAULT_FRAMEWORKS.join(',')})`,
        '  --label <string>                       Optional environment/database label',
        `  --timeout <seconds>                    Overall operation timeout in seconds (default: ${DEFAULT_TIMEOUT_SECONDS})`,
        '  --json                                 Emit compact machine-readable summary JSON to stdout',
        '  --keep-container                       Debug only: keep ephemeral container after run',
        '  -h, --help                             Show this help message',
      ].join('\n');

    case 'verify-sig':
      return [
        'Usage: backupcert verify-sig <report.json> [options]',
        '',
        'Verify the Ed25519 cryptographic signature and payload integrity of a BackupCert report offline.',
        '',
        'Options:',
        '  --pubkey <path>    Trusted Ed25519 public key PEM to pin verification against (recommended)',
        '  --json             Emit compact JSON verification result to stdout',
        '  -h, --help         Show this help message',
      ].join('\n');

    case 'root':
    default:
      return [
        'BackupCert — Zero-Egress PostgreSQL Restore Verification CLI',
        '',
        'Usage:',
        '  backupcert keygen [--out-dir <dir>] [--name <prefix>] [--force]',
        '  backupcert verify <backup-file> [options]',
        '  backupcert verify-sig <report.json> [--pubkey <path>] [--json]',
        '',
        'Commands:',
        '  keygen       Generate an Ed25519 signing keypair',
        '  verify       Restore a PostgreSQL backup in an isolated container and emit signed evidence',
        '  verify-sig   Verify a signed backupcert-report.json offline',
        '',
        'Global Options:',
        '  -h, --help       Show help for a command',
        '  -v, --version    Show CLI version',
        '',
        'Zero-egress local execution by Zybric (https://backupcert.com | support@backupcert.com).',
      ].join('\n');
  }
}
