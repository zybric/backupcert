import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CliUsageError, parseCliArgs } from '../../src/args.js';
import { runCli } from '../../src/cli.js';
import { generateEd25519KeyPair } from '../../src/crypto.js';
import { buildAndSignVerificationReport } from '../../src/verify.js';

function createMemoryIo() {
  const stdoutLines: string[] = [];
  const stderrLines: string[] = [];
  return {
    io: {
      stdout: (line: string) => stdoutLines.push(line),
      stderr: (line: string) => stderrLines.push(line),
    },
    get stdout() {
      return stdoutLines.join('\n');
    },
    get stderr() {
      return stderrLines.join('\n');
    },
  };
}

describe('CLI argument parsing', () => {
  it('parses verify flags including --rto-target-seconds and repeatable assertions', () => {
    const parsed = parseCliArgs([
      'verify',
      'backup.dump',
      '--pg-image',
      'postgres:17-alpine',
      '--format',
      'custom',
      '--assert-rows',
      'users>=10',
      '--assert-rows',
      'billing.orders==5',
      '--assert-sql',
      'has_admin=SELECT count(*) > 0 FROM users',
      '--rto-target-seconds',
      '45.5',
      '--key',
      'prod.key',
      '--out-dir',
      './evidence',
      '--frameworks',
      'SOC2-A1.2,DORA-Art12',
      '--label',
      'prod-rds',
      '--timeout',
      '600',
      '--json',
    ]);

    expect(parsed.command).toBe('verify');
    if (parsed.command === 'verify') {
      expect(parsed.backupFile).toBe('backup.dump');
      expect(parsed.pgImage).toBe('postgres:17-alpine');
      expect(parsed.format).toBe('custom');
      expect(parsed.rowAssertions).toHaveLength(2);
      expect(parsed.sqlAssertions).toHaveLength(1);
      expect(parsed.rtoTargetSeconds).toBe(45.5);
      expect(parsed.keyPath).toBe('prod.key');
      expect(parsed.outDir).toBe('./evidence');
      expect(parsed.frameworks).toEqual(['SOC2-A1.2', 'DORA-Art12']);
      expect(parsed.label).toBe('prod-rds');
      expect(parsed.timeoutSeconds).toBe(600);
      expect(parsed.json).toBe(true);
      expect(parsed.keepContainer).toBe(false);
    }
  });

  it('rejects invalid --rto-target-seconds values', () => {
    for (const invalid of ['0', '-10', 'abc', 'Infinity', 'NaN']) {
      expect(() => parseCliArgs(['verify', 'a.sql', '--rto-target-seconds', invalid])).toThrow(
        CliUsageError,
      );
    }
  });

  it('rejects invalid commands, missing positionals, and invalid keygen prefix', () => {
    expect(() => parseCliArgs(['unknown-cmd'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify-sig'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['keygen', '--name', '../escape'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--format', 'invalid'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--timeout', '0'])).toThrow(CliUsageError);
  });
});

describe('CLI commands: keygen and verify-sig', () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-unit-'));
  });

  afterEach(async () => {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  });

  it('generates Ed25519 keypair with mode 0600 private key and never prints private key', async () => {
    const cap = createMemoryIo();
    const code = await runCli(['keygen', '--out-dir', tmpDir, '--name', 'audit'], cap.io);
    expect(code).toBe(0);
    expect(cap.stdout).toContain('Public key SHA-256 fingerprint:');
    expect(cap.stdout).not.toContain('PRIVATE KEY');
    expect(cap.stderr).not.toContain('PRIVATE KEY');

    const keyStat = await fsp.stat(path.join(tmpDir, 'audit.key'));
    expect(keyStat.mode & 0o777).toBe(0o600);

    // Refuses overwrite without --force
    const cap2 = createMemoryIo();
    const code2 = await runCli(['keygen', '--out-dir', tmpDir, '--name', 'audit'], cap2.io);
    expect(code2).toBe(2);

    // Overwrites when --force is set
    const cap3 = createMemoryIo();
    const code3 = await runCli(['keygen', '--out-dir', tmpDir, '--name', 'audit', '--force'], cap3.io);
    expect(code3).toBe(0);
  });

  it('verifies valid, tampered, mismatched-key, and malformed reports via verify-sig', async () => {
    const pair = generateEd25519KeyPair();
    const otherPair = generateEd25519KeyPair();
    const pubPath = path.join(tmpDir, 'trusted.pub');
    const otherPubPath = path.join(tmpDir, 'other.pub');
    const reportPath = path.join(tmpDir, 'backupcert-report.json');
    const badJsonPath = path.join(tmpDir, 'bad.json');

    await fsp.writeFile(pubPath, pair.publicKeyPem, 'utf8');
    await fsp.writeFile(otherPubPath, otherPair.publicKeyPem, 'utf8');
    await fsp.writeFile(badJsonPath, '{not valid json', 'utf8');

    const envelope = buildAndSignVerificationReport({
      label: 'ci-test',
      frameworks: ['SOC2-A1.2'],
      backup: {
        fileName: 'sample.sql',
        sizeBytes: 128,
        sha256: 'd'.repeat(64),
        detectedFormat: 'plain',
        formatUsed: 'plain',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 500,
        restoreDurationMs: 200,
        verificationDurationMs: 100,
        rtoMs: 800,
        rtoTargetSeconds: 10,
      },
      restore: { success: true, exitCode: 0, errorSummary: null },
      tables: [],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });
    await fsp.writeFile(reportPath, JSON.stringify(envelope, null, 2), 'utf8');

    // Valid with pinned --pubkey
    const capValid = createMemoryIo();
    expect(await runCli(['verify-sig', reportPath, '--pubkey', pubPath], capValid.io)).toBe(0);
    expect(capValid.stdout).toContain('Signature VALID');
    expect(capValid.stderr).toBe('');

    // Valid without --pubkey (warns)
    const capNoPin = createMemoryIo();
    expect(await runCli(['verify-sig', reportPath], capNoPin.io)).toBe(0);
    expect(capNoPin.stderr).toContain('Verified against embedded public key');

    // JSON output mode
    const capJson = createMemoryIo();
    expect(await runCli(['verify-sig', reportPath, '--pubkey', pubPath, '--json'], capJson.io)).toBe(0);
    const parsedJson = JSON.parse(capJson.stdout) as { valid: boolean; usedPinnedKey: boolean };
    expect(parsedJson.valid).toBe(true);
    expect(parsedJson.usedPinnedKey).toBe(true);

    // Wrong --pubkey -> exit 1
    const capWrongKey = createMemoryIo();
    expect(await runCli(['verify-sig', reportPath, '--pubkey', otherPubPath], capWrongKey.io)).toBe(1);

    // Tampered report -> exit 1
    const tampered = structuredClone(envelope);
    tampered.report.timing.rtoMs = 1;
    await fsp.writeFile(reportPath, JSON.stringify(tampered, null, 2), 'utf8');
    const capTampered = createMemoryIo();
    expect(await runCli(['verify-sig', reportPath, '--pubkey', pubPath], capTampered.io)).toBe(1);

    // Corrupt JSON -> exit 2
    const capBad = createMemoryIo();
    expect(await runCli(['verify-sig', badJsonPath], capBad.io)).toBe(2);

    // Missing backup file on verify -> exit 2
    const capMissing = createMemoryIo();
    expect(await runCli(['verify', path.join(tmpDir, 'does-not-exist.dump')], capMissing.io)).toBe(2);
  });
});
