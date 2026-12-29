import { execFileSync } from 'node:child_process';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CliUsageError, MAX_TIMEOUT_SECONDS, parseCliArgs } from '../../src/args.js';
import { runCli } from '../../src/cli.js';
import { generateEd25519KeyPair } from '../../src/crypto.js';
import { buildAndSignVerificationReport, writeOutputFileSafely } from '../../src/verify.js';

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

  it('rejects invalid --rto-target-seconds values including overflow, sub-ms underflow, and non-decimal literals (BC-FZ-05 / P2)', () => {
    for (const invalid of [
      '0',
      '-10',
      'abc',
      'Infinity',
      'NaN',
      '1e308',
      '1e16',
      '1e-9',
      '0.0004',
      '0x10',
      '0X10',
      '0o10',
      '0b10',
      ' 10 ',
    ]) {
      expect(() => parseCliArgs(['verify', 'a.sql', '--rto-target-seconds', invalid])).toThrow(
        CliUsageError,
      );
    }
    const minValid = parseCliArgs(['verify', 'a.sql', '--rto-target-seconds', '0.001']);
    expect(minValid.command).toBe('verify');
    if (minValid.command === 'verify') {
      expect(minValid.rtoTargetSeconds).toBe(0.001);
    }
  });

  it('rejects --timeout values that overflow 32-bit setTimeout (BC-FZ-06)', () => {
    for (const invalid of ['0', '-5', '2147484', '999999999999']) {
      expect(() => parseCliArgs(['verify', 'a.sql', '--timeout', invalid])).toThrow(CliUsageError);
    }
    const maxValid = parseCliArgs(['verify', 'a.sql', '--timeout', String(MAX_TIMEOUT_SECONDS)]);
    expect(maxValid.command).toBe('verify');
    if (maxValid.command === 'verify') {
      expect(maxValid.timeoutSeconds).toBe(MAX_TIMEOUT_SECONDS);
    }
  });

  it('supports POSIX -- end-of-options separator for filenames starting with - (BC-FZ-11)', () => {
    const verifyDash = parseCliArgs(['verify', '--', '--dbname=evil.sql']);
    expect(verifyDash.command).toBe('verify');
    if (verifyDash.command === 'verify') {
      expect(verifyDash.backupFile).toBe('--dbname=evil.sql');
    }

    const verifyOptsThenDash = parseCliArgs(['verify', '--out-dir', './out', '--', '-v.dump']);
    expect(verifyOptsThenDash.command).toBe('verify');
    if (verifyOptsThenDash.command === 'verify') {
      expect(verifyOptsThenDash.outDir).toBe('./out');
      expect(verifyOptsThenDash.backupFile).toBe('-v.dump');
    }

    const verifyHelpName = parseCliArgs(['verify', '--', '--help']);
    expect(verifyHelpName.command).toBe('verify');
    if (verifyHelpName.command === 'verify') {
      expect(verifyHelpName.backupFile).toBe('--help');
    }

    const verifySigDash = parseCliArgs(['verify-sig', '--', '-report.json']);
    expect(verifySigDash.command).toBe('verify-sig');
    if (verifySigDash.command === 'verify-sig') {
      expect(verifySigDash.reportPath).toBe('-report.json');
    }

    const verifySigOptsThenDash = parseCliArgs([
      'verify-sig',
      '--pubkey',
      'pub.pem',
      '--json',
      '--',
      '--weird-report.json',
    ]);
    expect(verifySigOptsThenDash.command).toBe('verify-sig');
    if (verifySigOptsThenDash.command === 'verify-sig') {
      expect(verifySigOptsThenDash.pubkeyPath).toBe('pub.pem');
      expect(verifySigOptsThenDash.json).toBe(true);
      expect(verifySigOptsThenDash.reportPath).toBe('--weird-report.json');
    }

    expect(() => parseCliArgs(['verify', '--'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', '--', '-a.sql', '-b.sql'])).toThrow(CliUsageError);
  });

  it('rejects invalid commands, missing positionals, invalid --pg-image, and invalid keygen prefix', () => {
    expect(() => parseCliArgs(['unknown-cmd'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify-sig'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['keygen', '--name', '../escape'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--format', 'invalid'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--timeout', '0'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=-v'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=--privileged'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16 --privileged'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\x07alpine'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\x7falpine'])).toThrow(
      CliUsageError,
    );

    const defaults = parseCliArgs(['verify', 'a.sql']);
    expect(defaults.command).toBe('verify');
    if (defaults.command === 'verify') {
      expect(defaults.frameworks).toEqual(['SOC2-A1.3', 'ISO27001-8.13', 'DORA-Art12']);
    }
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

    // Overwrites atomically when --force is set, tightening permissions from 0644 -> 0600 without temp leftovers
    const privPath = path.join(tmpDir, 'audit.key');
    await fsp.chmod(privPath, 0o644);
    const oldIno = (await fsp.lstat(privPath)).ino;
    const cap3 = createMemoryIo();
    const code3 = await runCli(['keygen', '--out-dir', tmpDir, '--name', 'audit', '--force'], cap3.io);
    expect(code3).toBe(0);
    const newStat = await fsp.lstat(privPath);
    expect(newStat.mode & 0o777).toBe(0o600);
    expect(newStat.ino).not.toBe(oldIno);
    const remainingFiles = await fsp.readdir(tmpDir);
    expect(remainingFiles.sort()).toEqual(['audit.key', 'audit.pub']);
  });

  it('refuses to write through symlinks in keygen with or without --force', async () => {
    const victimPath = path.join(tmpDir, 'victim.txt');
    await fsp.writeFile(victimPath, 'DO_NOT_OVERWRITE', 'utf8');

    const keyLink = path.join(tmpDir, 'symkey.key');
    await fsp.symlink(victimPath, keyLink);

    // Without --force
    const cap1 = createMemoryIo();
    expect(await runCli(['keygen', '--out-dir', tmpDir, '--name', 'symkey'], cap1.io)).toBe(2);
    expect(cap1.stderr).toContain('symbolic link');
    expect(await fsp.readFile(victimPath, 'utf8')).toBe('DO_NOT_OVERWRITE');

    // With --force (must still refuse!)
    const cap2 = createMemoryIo();
    expect(await runCli(['keygen', '--out-dir', tmpDir, '--name', 'symkey', '--force'], cap2.io)).toBe(2);
    expect(cap2.stderr).toContain('symbolic link');
    expect(await fsp.readFile(victimPath, 'utf8')).toBe('DO_NOT_OVERWRITE');

    // Dangling symlink on .pub must also be refused with --force, leaving no .key file behind
    const pubLink = path.join(tmpDir, 'sympub.pub');
    await fsp.symlink(path.join(tmpDir, 'nonexistent-target'), pubLink);
    const cap3 = createMemoryIo();
    expect(await runCli(['keygen', '--out-dir', tmpDir, '--name', 'sympub', '--force'], cap3.io)).toBe(2);
    expect(cap3.stderr).toContain('symbolic link');
    await expect(fsp.lstat(path.join(tmpDir, 'sympub.key'))).rejects.toThrow();
  });

  it('rejects BC-CLI-05 duplicate JSON keys (plain & unicode-escaped), tampered schemaVersion, and extra envelope/signature keys in verify-sig', async () => {
    const pair = generateEd25519KeyPair();
    const pubPath = path.join(tmpDir, 'trusted.pub');
    await fsp.writeFile(pubPath, pair.publicKeyPem, 'utf8');

    const failEnvelope = buildAndSignVerificationReport({
      label: 'fail-drill',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'broken.sql',
        sizeBytes: 128,
        sha256: 'e'.repeat(64),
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
      restore: { success: false, exitCode: 3, errorSummary: 'ERROR: restore failed' },
      tables: [],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });

    const validJson = JSON.stringify(failEnvelope, null, 2);

    // PoC 1: Insert duplicate "status": "PASS" before "status": "FAIL"
    const dupKeyJson = validJson.replace(
      '"status": "FAIL",',
      '"status": "PASS",\n    "status": "FAIL",',
    );
    const dupKeyPath = path.join(tmpDir, 'dup-key.json');
    await fsp.writeFile(dupKeyPath, dupKeyJson, 'utf8');

    const capDup = createMemoryIo();
    expect(await runCli(['verify-sig', dupKeyPath, '--pubkey', pubPath], capDup.io)).toBe(1);
    expect(capDup.stderr).toContain('Duplicate JSON object key');

    const capDupJson = createMemoryIo();
    expect(await runCli(['verify-sig', dupKeyPath, '--pubkey', pubPath, '--json'], capDupJson.io)).toBe(1);
    const dupResult = JSON.parse(capDupJson.stdout) as { valid: boolean; errors: string[] };
    expect(dupResult.valid).toBe(false);
    expect(dupResult.errors[0]).toContain('Duplicate JSON object key');

    // PoC 2: Unicode-escaped duplicate "\u0073tatus": "PASS" before "status": "FAIL"
    const unicodeDupJson = validJson.replace(
      '"status": "FAIL",',
      '"\\u0073tatus": "PASS",\n    "status": "FAIL",',
    );
    const unicodeDupPath = path.join(tmpDir, 'unicode-dup.json');
    await fsp.writeFile(unicodeDupPath, unicodeDupJson, 'utf8');

    const capUniDup = createMemoryIo();
    expect(await runCli(['verify-sig', unicodeDupPath, '--pubkey', pubPath], capUniDup.io)).toBe(1);
    expect(capUniDup.stderr).toContain('Duplicate JSON object key');

    // PoC 3: Tampered schemaVersion
    const badSchemaPath = path.join(tmpDir, 'bad-schema.json');
    await fsp.writeFile(
      badSchemaPath,
      JSON.stringify({ ...structuredClone(failEnvelope), schemaVersion: '9.9.9' }, null, 2),
      'utf8',
    );
    const capSchema = createMemoryIo();
    expect(await runCli(['verify-sig', badSchemaPath, '--pubkey', pubPath], capSchema.io)).toBe(1);
    expect(capSchema.stderr).toContain('Unsupported schemaVersion');

    // PoC 4: Extra envelope key
    const extraEnvPath = path.join(tmpDir, 'extra-env.json');
    await fsp.writeFile(
      extraEnvPath,
      JSON.stringify({ ...structuredClone(failEnvelope), status: 'PASS' }, null, 2),
      'utf8',
    );
    const capExtraEnv = createMemoryIo();
    expect(await runCli(['verify-sig', extraEnvPath, '--pubkey', pubPath], capExtraEnv.io)).toBe(1);
    expect(capExtraEnv.stderr).toContain('Unexpected property "status" in report envelope');

    // PoC 5: Extra signature key
    const extraSigObj = structuredClone(failEnvelope) as unknown as {
      schemaVersion: string;
      report: unknown;
      signature: Record<string, unknown>;
    };
    extraSigObj.signature.extraField = 'injected';
    const extraSigPath = path.join(tmpDir, 'extra-sig.json');
    await fsp.writeFile(extraSigPath, JSON.stringify(extraSigObj, null, 2), 'utf8');
    const capExtraSig = createMemoryIo();
    expect(await runCli(['verify-sig', extraSigPath, '--pubkey', pubPath], capExtraSig.io)).toBe(1);
    expect(capExtraSig.stderr).toContain('Unexpected property "extraField" in signature block');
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

    // BC-FZ-09: verify-sig --pubkey priv.pem must fail with exit 2
    const privPath = path.join(tmpDir, 'priv.pem');
    await fsp.writeFile(privPath, pair.privateKeyPem, 'utf8');
    await fsp.writeFile(reportPath, JSON.stringify(envelope, null, 2), 'utf8');
    const capPrivKey = createMemoryIo();
    expect(await runCli(['verify-sig', reportPath, '--pubkey', privPath], capPrivKey.io)).toBe(2);
    expect(capPrivKey.stderr).toContain('PRIVATE KEY');
  });

  it('rejects 0-byte backup files early and rejects empty-payload .sql.gz during verify (BC-FZ-01)', async () => {
    const outDir = path.join(tmpDir, 'out-empty');

    // 0-byte .sql, .dump, .tar, .sql.gz must fail immediately before Docker with exit 2
    for (const fileName of ['empty.sql', 'empty.dump', 'empty.tar', 'empty.sql.gz']) {
      const p = path.join(tmpDir, fileName);
      await fsp.writeFile(p, Buffer.alloc(0));
      const cap = createMemoryIo();
      const code = await runCli(['verify', p, '--out-dir', outDir, '--json'], cap.io);
      expect(code).toBe(2);
      expect(cap.stderr).toContain('empty (0 bytes)');
      expect(cap.stdout).not.toContain('"PASS"');
    }

    // Empty-payload .sql.gz (20-byte valid gzip stream decompressing to 0 bytes) with mock docker
    // must NEVER emit PASS and must exit non-zero (exit 1, status: FAIL)
    const emptyGzPath = path.join(tmpDir, 'empty-payload.sql.gz');
    await fsp.writeFile(emptyGzPath, zlib.gzipSync(Buffer.alloc(0)));

    const mockBinDir = path.join(tmpDir, 'mock-bin');
    await fsp.mkdir(mockBinDir, { recursive: true });
    const mockDockerPath = path.join(mockBinDir, 'docker');
    await fsp.writeFile(
      mockDockerPath,
      [
        '#!/bin/sh',
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-123"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.6"; exit 0 ;;',
        '      *ON_ERROR_STOP=1*) cat >/dev/null; exit 0 ;;',
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      const gzOutDir = path.join(tmpDir, 'out-empty-gz');
      const capGz = createMemoryIo();
      const code = await runCli(['verify', emptyGzPath, '--out-dir', gzOutDir, '--json'], capGz.io);
      expect(code).toBe(1);
      const summary = JSON.parse(capGz.stdout) as { status: string };
      expect(summary.status).toBe('FAIL');
      const reportJson = JSON.parse(
        await fsp.readFile(path.join(gzOutDir, 'backupcert-report.json'), 'utf8'),
      ) as { report: { status: string; restore: { success: boolean; errorSummary: string | null } } };
      expect(reportJson.report.status).toBe('FAIL');
      expect(reportJson.report.restore.success).toBe(false);
      expect(reportJson.report.restore.errorSummary).toContain('0 bytes');
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('refuses to write verify report files through live or dangling symlinks in --out-dir (BC-FZ-02)', async () => {
    const validSql = path.join(tmpDir, 'valid.sql');
    await fsp.writeFile(validSql, 'CREATE TABLE t(id INT);\n', 'utf8');

    const targets = [
      'backupcert-report.json',
      'backupcert-report.md',
      'backupcert-report.html',
      'backupcert.pub',
    ];

    for (const fileName of targets) {
      // Live symlink test
      const liveOutDir = path.join(tmpDir, `live-${fileName}`);
      await fsp.mkdir(liveOutDir, { recursive: true });
      const victimPath = path.join(tmpDir, `victim-${fileName}.txt`);
      await fsp.writeFile(victimPath, 'UNMODIFIED_VICTIM', 'utf8');
      await fsp.symlink(victimPath, path.join(liveOutDir, fileName));

      const capLive = createMemoryIo();
      const liveCode = await runCli(['verify', validSql, '--out-dir', liveOutDir, '--json'], capLive.io);
      expect(liveCode).toBe(2);
      expect(capLive.stderr).toContain('symbolic link');
      expect(await fsp.readFile(victimPath, 'utf8')).toBe('UNMODIFIED_VICTIM');

      // Dangling symlink test
      const danglingOutDir = path.join(tmpDir, `dangling-${fileName}`);
      await fsp.mkdir(danglingOutDir, { recursive: true });
      const danglingTarget = path.join(tmpDir, `nonexistent-${fileName}.txt`);
      await fsp.symlink(danglingTarget, path.join(danglingOutDir, fileName));

      const capDangling = createMemoryIo();
      const danglingCode = await runCli(
        ['verify', validSql, '--out-dir', danglingOutDir, '--json'],
        capDangling.io,
      );
      expect(danglingCode).toBe(2);
      expect(capDangling.stderr).toContain('symbolic link');
      await expect(fsp.lstat(danglingTarget)).rejects.toThrow();

      // Direct writeOutputFileSafely check (post-restore TOCTOU protection)
      await expect(
        writeOutputFileSafely(path.join(liveOutDir, fileName), 'OVERWRITE', 0o644, fileName),
      ).rejects.toThrow('symbolic link');
      expect(await fsp.readFile(victimPath, 'utf8')).toBe('UNMODIFIED_VICTIM');
    }
  });

  it('rejects FIFO named pipes and symlinks to FIFOs immediately across verify, verify --key, verify-sig, and verify-sig --pubkey (BC-FZ-07)', async () => {
    const fifoPath = path.join(tmpDir, 'test.fifo');
    const fifoLinkPath = path.join(tmpDir, 'link-to.fifo');
    execFileSync('mkfifo', [fifoPath]);
    await fsp.symlink(fifoPath, fifoLinkPath);

    const validSql = path.join(tmpDir, 'valid.sql');
    await fsp.writeFile(validSql, 'CREATE TABLE t(id INT);\n', 'utf8');

    const pair = generateEd25519KeyPair();
    const reportPath = path.join(tmpDir, 'valid-report.json');
    const envelope = buildAndSignVerificationReport({
      label: 'fifo-test',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'valid.sql',
        sizeBytes: 24,
        sha256: 'a'.repeat(64),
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
        bootDurationMs: 100,
        restoreDurationMs: 50,
        verificationDurationMs: 20,
        rtoMs: 170,
        rtoTargetSeconds: null,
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

    for (const target of [fifoPath, fifoLinkPath]) {
      const invocations: string[][] = [
        ['verify', target, '--timeout', '1', '--out-dir', path.join(tmpDir, 'out-fifo')],
        ['verify', validSql, '--key', target, '--timeout', '1', '--out-dir', path.join(tmpDir, 'out-fifo-key')],
        ['verify-sig', target],
        ['verify-sig', reportPath, '--pubkey', target],
      ];

      for (const argv of invocations) {
        const cap = createMemoryIo();
        const start = performance.now();
        const code = await runCli(argv, cap.io);
        const elapsedMs = performance.now() - start;

        expect(code).toBe(2);
        expect(elapsedMs).toBeLessThan(500);
        expect(cap.stderr).toContain('not a regular file');
      }
    }
  });

  it('rejects symlinked --out-dir and symlinked ancestor directories in verify and keygen while allowing macOS /tmp root symlink (BC-R4-04)', async () => {
    const validSql = path.join(tmpDir, 'valid.sql');
    await fsp.writeFile(validSql, 'CREATE TABLE t(id INT);\n', 'utf8');

    const victimDir = path.join(tmpDir, 'victim-dir');
    await fsp.mkdir(victimDir, { recursive: true });
    const sentinelFile = path.join(victimDir, 'backupcert.key');
    await fsp.writeFile(sentinelFile, 'ORIGINAL_VICTIM_DATA', 'utf8');

    const symlinkOut = path.join(tmpDir, 'symlink-out');
    await fsp.symlink(victimDir, symlinkOut);

    // Mock docker with a call counter to prove 0 Docker calls occur on symlink rejection
    const mockBinDir = path.join(tmpDir, 'mock-bin-r4-04');
    const dockerCallsLog = path.join(tmpDir, 'docker-calls.log');
    await fsp.mkdir(mockBinDir, { recursive: true });
    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      `#!/bin/sh\necho "$*" >> "${dockerCallsLog}"\nexit 0\n`,
      { mode: 0o755 },
    );

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      // 1. verify --out-dir <symlink>
      const capVerifyDirect = createMemoryIo();
      expect(
        await runCli(['verify', validSql, '--out-dir', symlinkOut, '--json'], capVerifyDirect.io),
      ).toBe(2);
      expect(capVerifyDirect.stderr).toContain('symbolic link');
      const errJson1 = JSON.parse(capVerifyDirect.stdout) as { status: string; exitCode: number };
      expect(errJson1.status).toBe('ERROR');
      expect(errJson1.exitCode).toBe(2);

      // 2. verify --out-dir <symlink>/sub
      const capVerifySub = createMemoryIo();
      expect(
        await runCli(
          ['verify', validSql, '--out-dir', path.join(symlinkOut, 'sub')],
          capVerifySub.io,
        ),
      ).toBe(2);
      expect(capVerifySub.stderr).toContain('symbolic link');

      // 3. keygen --out-dir <symlink> --force
      const capKeygenDirect = createMemoryIo();
      expect(
        await runCli(['keygen', '--out-dir', symlinkOut, '--force'], capKeygenDirect.io),
      ).toBe(2);
      expect(capKeygenDirect.stderr).toContain('symbolic link');

      // 4. keygen --out-dir <symlink>/sub
      const capKeygenSub = createMemoryIo();
      expect(
        await runCli(['keygen', '--out-dir', path.join(symlinkOut, 'sub')], capKeygenSub.io),
      ).toBe(2);
      expect(capKeygenSub.stderr).toContain('symbolic link');

      // Verify zero writes, zero subdirectories created, and 0 Docker calls
      expect(await fsp.readFile(sentinelFile, 'utf8')).toBe('ORIGINAL_VICTIM_DATA');
      expect(await fsp.readdir(victimDir)).toEqual(['backupcert.key']);
      await expect(fsp.lstat(dockerCallsLog)).rejects.toThrow();
    } finally {
      process.env.PATH = prevPath;
    }

    // Regression check: paths beneath /tmp (symlinked /tmp -> /private/tmp on macOS) MUST succeed
    const tmpBase = await fsp.mkdtemp(path.join('/tmp', 'backupcert-r4-04-'));
    try {
      const keyOut = path.join(tmpBase, 'keys-sub');
      const capMacTmp = createMemoryIo();
      expect(await runCli(['keygen', '--out-dir', keyOut, '--name', 'ok'], capMacTmp.io)).toBe(0);
      const stat = await fsp.stat(path.join(keyOut, 'ok.key'));
      expect(stat.mode & 0o777).toBe(0o600);
    } finally {
      await fsp.rm(tmpBase, { recursive: true, force: true });
    }
  });

  it('rejects >4096 B FCOMMENT gzipped PGDMP at preflight with exit 2 and 0 Docker calls (BC-R4-05) and redacts spoofed psql: PII end-to-end in reports (BC-R4-01)', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-r4-e2e');
    const dockerCallsLog = path.join(tmpDir, 'docker-e2e-calls.log');
    await fsp.mkdir(mockBinDir, { recursive: true });
    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      [
        '#!/bin/sh',
        `echo "$*" >> "${dockerCallsLog}"`,
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-r4"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.6"; exit 0 ;;',
        '      *ON_ERROR_STOP=1*)',
        '        cat >/dev/null',
        '        printf "%s\\n" \'DETAIL:  Failing row contains (1, ok)).\' \'psql:stdin:1: NOTICE: PII_SSN_999_88_7777_L1\' \'MORE_PII_SSN_999_88_7777_L2\' \').\' >&2',
        '        exit 3 ;;',
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    // Build gzipped PGDMP with 4500-byte RFC 1952 FCOMMENT header (FLG = 0x10)
    const rawDeflatePgdmp = zlib.deflateRawSync(Buffer.from('PGDMP\x01\x0e\x00custom-dump', 'binary'));
    const headerPgdmp = Buffer.concat([
      Buffer.from([0x1f, 0x8b, 0x08, 0x10, 0, 0, 0, 0, 0, 0xff]),
      Buffer.from('c'.repeat(4500), 'latin1'),
      Buffer.from([0x00]),
      rawDeflatePgdmp,
      Buffer.alloc(8, 0),
    ]);
    const disguisedPath = path.join(tmpDir, 'disguised-large-hdr.sql.gz');
    await fsp.writeFile(disguisedPath, headerPgdmp);

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      // 1. BC-R4-05: must reject at preflight with exit 2 and 0 Docker calls
      const capR405 = createMemoryIo();
      const codeR405 = await runCli(
        ['verify', disguisedPath, '--out-dir', path.join(tmpDir, 'out-r4-05'), '--json'],
        capR405.io,
      );
      expect(codeR405).toBe(2);
      expect(capR405.stderr).toContain('PGDMP');
      const jsonR405 = JSON.parse(capR405.stdout) as { status: string; errorType: string; exitCode: number };
      expect(jsonR405.status).toBe('ERROR');
      expect(jsonR405.errorType).toBe('UnsupportedBackupFormatError');
      expect(jsonR405.exitCode).toBe(2);
      await expect(fsp.lstat(dockerCallsLog)).rejects.toThrow();

      // 1b. PR #7 P1-1: multi-member concatenated gzip (empty + PGDMP and split PGDM + P)
      //     must reject at preflight with exit 2 and 0 Docker calls
      const multiEmptyPgdmp = path.join(tmpDir, 'multi-empty-pgdmp.sql.gz');
      await fsp.writeFile(
        multiEmptyPgdmp,
        Buffer.concat([
          zlib.gzipSync(Buffer.alloc(0)),
          zlib.gzipSync(Buffer.from('PGDMP\x01\x0e\x00rest', 'binary')),
        ]),
      );
      const capMulti1 = createMemoryIo();
      expect(
        await runCli(['verify', multiEmptyPgdmp, '--out-dir', path.join(tmpDir, 'out-multi1'), '--json'], capMulti1.io),
      ).toBe(2);
      expect(capMulti1.stderr).toContain('PGDMP');

      const multiSplitPgdmp = path.join(tmpDir, 'multi-split-pgdmp.sql.gz');
      await fsp.writeFile(
        multiSplitPgdmp,
        Buffer.concat([
          zlib.gzipSync(Buffer.from('PGDM', 'binary')),
          zlib.gzipSync(Buffer.from('P\x01\x0e\x00rest', 'binary')),
        ]),
      );
      const capMulti2 = createMemoryIo();
      expect(
        await runCli(['verify', multiSplitPgdmp, '--out-dir', path.join(tmpDir, 'out-multi2'), '--json'], capMulti2.io),
      ).toBe(2);
      expect(capMulti2.stderr).toContain('PGDMP');

      // Exact 4096 B empty Member 1 + Member 2 PGDMP must also reject at preflight with 0 Docker calls
      const exact4096Empty = Buffer.concat([
        Buffer.from([0x1f, 0x8b, 0x08, 0x10, 0, 0, 0, 0, 0, 0xff]),
        Buffer.from('c'.repeat(4075), 'latin1'),
        Buffer.from([0x00]),
        zlib.deflateRawSync(Buffer.alloc(0)),
        Buffer.alloc(8, 0),
      ]);
      expect(exact4096Empty.length).toBe(4096);
      const multiExact4096 = path.join(tmpDir, 'multi-exact-4096-pgdmp.sql.gz');
      await fsp.writeFile(
        multiExact4096,
        Buffer.concat([exact4096Empty, zlib.gzipSync(Buffer.from('PGDMP\x01\x0e\x00rest', 'binary'))]),
      );
      const capMulti3 = createMemoryIo();
      expect(
        await runCli(['verify', multiExact4096, '--out-dir', path.join(tmpDir, 'out-multi3'), '--json'], capMulti3.io),
      ).toBe(2);
      expect(capMulti3.stderr).toContain('PGDMP');
      await expect(fsp.lstat(dockerCallsLog)).rejects.toThrow();

      // 2. BC-R4-01 end-to-end: mock docker emits spoofed psql: line inside Failing row contains ->
      //    zero PII in .json, .md, and .html reports
      const validSql = path.join(tmpDir, 'trigger-r4-01.sql');
      await fsp.writeFile(validSql, 'SELECT 1;\n', 'utf8');
      const outR401 = path.join(tmpDir, 'out-r4-01');
      const capR401 = createMemoryIo();
      const codeR401 = await runCli(['verify', validSql, '--out-dir', outR401, '--json'], capR401.io);
      expect(codeR401).toBe(1);

      for (const reportFile of [
        'backupcert-report.json',
        'backupcert-report.md',
        'backupcert-report.html',
      ]) {
        const content = await fsp.readFile(path.join(outR401, reportFile), 'utf8');
        expect(content, reportFile).not.toContain('PII_SSN_999_88_7777_L1');
        expect(content, reportFile).not.toContain('MORE_PII_SSN_999_88_7777_L2');
        expect(content, reportFile).toContain('[REDACTED]');
      }
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('emits structured JSON on --json preflight errors for verify and verify-sig (P2)', async () => {
    const capVerifyErr = createMemoryIo();
    expect(
      await runCli(['verify', path.join(tmpDir, 'missing.sql'), '--json'], capVerifyErr.io),
    ).toBe(2);
    const verifyErrObj = JSON.parse(capVerifyErr.stdout) as {
      status: string;
      error: string;
      exitCode: number;
    };
    expect(verifyErrObj.status).toBe('ERROR');
    expect(verifyErrObj.exitCode).toBe(2);
    expect(verifyErrObj.error.length).toBeGreaterThan(0);

    const capSigMissing = createMemoryIo();
    expect(
      await runCli(['verify-sig', path.join(tmpDir, 'missing.json'), '--json'], capSigMissing.io),
    ).toBe(2);
    const sigMissingObj = JSON.parse(capSigMissing.stdout) as { status: string; exitCode: number };
    expect(sigMissingObj.status).toBe('ERROR');
    expect(sigMissingObj.exitCode).toBe(2);

    const badJson = path.join(tmpDir, 'corrupt.json');
    await fsp.writeFile(badJson, '{bad', 'utf8');
    const capSigBad = createMemoryIo();
    expect(await runCli(['verify-sig', badJson, '--json'], capSigBad.io)).toBe(2);
    const sigBadObj = JSON.parse(capSigBad.stdout) as { status: string; exitCode: number };
    expect(sigBadObj.status).toBe('ERROR');
    expect(sigBadObj.exitCode).toBe(2);
  });

  it('rejects 900-empty-stored-block gzipped PGDMP with exit 2 and 0 Docker calls (BC-29R2-05) and redacts XML DETAIL Command was: escape end-to-end across signed JSON/MD/HTML reports (BC-29R2-01)', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-r2-e2e');
    const dockerCallsLog = path.join(tmpDir, 'docker-r2-calls.log');
    await fsp.mkdir(mockBinDir, { recursive: true });
    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      [
        '#!/bin/sh',
        `echo "$*" >> "${dockerCallsLog}"`,
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-r2"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.6"; exit 0 ;;',
        '      *ON_ERROR_STOP=1*)',
        '        cat >/dev/null',
        '        printf "%s\\n" \'ERROR:  invalid XML content\' \'DETAIL:  line 1: StartTag: invalid element name\' \'<record>\' \'Command was: SELECT 1;\' \'pg_restore: warning: alice@corp.example\' \'raw_customer_ssn=SSN-123-45-6789\' \'</record>\' >&2',
        '        exit 3 ;;',
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    // Synthesize RFC 1952 gzip with 900 empty RFC 1951 DEFLATE stored blocks + >64 KiB PGDMP payload
    const emptyStoredBlock = Buffer.from([0x00, 0x00, 0x00, 0xff, 0xff]);
    const largePgdmp = Buffer.concat([
      Buffer.from('PGDMP\x01\x0e\x00', 'binary'),
      Buffer.alloc(70 * 1024, 0x41),
    ]);
    const gzipHeader = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
    const trailer = Buffer.alloc(8);
    trailer.writeUInt32LE(zlib.crc32(largePgdmp) >>> 0, 0);
    trailer.writeUInt32LE(largePgdmp.length >>> 0, 4);
    const paddedPgdmpGz = Buffer.concat([
      gzipHeader,
      ...Array.from({ length: 900 }, () => emptyStoredBlock),
      zlib.deflateRawSync(largePgdmp),
      trailer,
    ]);
    const paddedPath = path.join(tmpDir, 'padded-900-pgdmp.sql.gz');
    await fsp.writeFile(paddedPath, paddedPgdmpGz);

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      // 1. BC-29R2-05: must fail closed at preflight with exit 2 and 0 Docker calls
      const capR205 = createMemoryIo();
      const codeR205 = await runCli(
        ['verify', paddedPath, '--out-dir', path.join(tmpDir, 'out-r2-05'), '--json'],
        capR205.io,
      );
      expect(codeR205).toBe(2);
      expect(capR205.stderr).toContain('PGDMP');
      const jsonR205 = JSON.parse(capR205.stdout) as { status: string; errorType: string; exitCode: number };
      expect(jsonR205.status).toBe('ERROR');
      expect(jsonR205.errorType).toBe('UnsupportedBackupFormatError');
      expect(jsonR205.exitCode).toBe(2);
      await expect(fsp.lstat(dockerCallsLog)).rejects.toThrow();

      // 2. BC-29R2-01 end-to-end: verify emits validly signed reports with 0 PII
      const validSql = path.join(tmpDir, 'trigger-r2-01.sql');
      await fsp.writeFile(validSql, 'SELECT 1;\n', 'utf8');
      const outR201 = path.join(tmpDir, 'out-r2-01');
      const capR201 = createMemoryIo();
      const codeR201 = await runCli(['verify', validSql, '--out-dir', outR201, '--json'], capR201.io);
      expect(codeR201).toBe(1);

      const capVerifySig = createMemoryIo();
      expect(
        await runCli(
          [
            'verify-sig',
            path.join(outR201, 'backupcert-report.json'),
            '--pubkey',
            path.join(outR201, 'backupcert.pub'),
          ],
          capVerifySig.io,
        ),
      ).toBe(0);

      for (const reportFile of [
        'backupcert-report.json',
        'backupcert-report.md',
        'backupcert-report.html',
      ]) {
        const content = await fsp.readFile(path.join(outR201, reportFile), 'utf8');
        expect(content, reportFile).not.toContain('alice@corp.example');
        expect(content, reportFile).not.toContain('SSN-123-45-6789');
        expect(content, reportFile).toContain('[REDACTED]');
      }

      // 3. PR #8 Round 1 P1 #1 end-to-end: trailing-quote with same-kind bare ERROR closer ->
      //    verify emits validly signed reports with 0 PII in .json, .md, and .html
      await fsp.writeFile(
        path.join(mockBinDir, 'docker'),
        [
          '#!/bin/sh',
          'cmd="$1"',
          'case "$cmd" in',
          '  info) echo "27.0.0"; exit 0 ;;',
          '  run) echo "mock-cid-r2-p1"; exit 0 ;;',
          '  rm) exit 0 ;;',
          '  inspect) exit 1 ;;',
          '  exec)',
          '    case "$*" in',
          '      *pg_isready*) exit 0 ;;',
          '      *"SELECT 1"*) echo "1"; exit 0 ;;',
          '      *"version()"*) echo "PostgreSQL 16.6"; exit 0 ;;',
          '      *ON_ERROR_STOP=1*)',
          '        cat >/dev/null',
          '        printf "%s\\n" \'psql:<stdin>:1: ERROR:  invalid input syntax for type integer: "1"\' \'WARNING:  alice@corp.example\' \'raw_row=SSN-123-45-6789\' \'ERROR:  invalid input syntax for type integer: "2"\' >&2',
          '        exit 3 ;;',
          '      *) exit 0 ;;',
          '    esac',
          '    ;;',
          '  *) exit 0 ;;',
          'esac',
        ].join('\n'),
        { mode: 0o755 },
      );

      const outR2P1 = path.join(tmpDir, 'out-r2-p1-trailing-quote');
      const capR2P1 = createMemoryIo();
      expect(await runCli(['verify', validSql, '--out-dir', outR2P1, '--json'], capR2P1.io)).toBe(1);

      const capVerifySigP1 = createMemoryIo();
      expect(
        await runCli(
          [
            'verify-sig',
            path.join(outR2P1, 'backupcert-report.json'),
            '--pubkey',
            path.join(outR2P1, 'backupcert.pub'),
          ],
          capVerifySigP1.io,
        ),
      ).toBe(0);

      for (const reportFile of [
        'backupcert-report.json',
        'backupcert-report.md',
        'backupcert-report.html',
      ]) {
        const content = await fsp.readFile(path.join(outR2P1, reportFile), 'utf8');
        expect(content, reportFile).not.toContain('alice@corp.example');
        expect(content, reportFile).not.toContain('SSN-123-45-6789');
        expect(content, reportFile).toContain('[REDACTED]');
      }
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('records signed restore provenance, pg_extension inventory, emptyTableCount, and zero-PII failure diagnostics end-to-end across JSON/MD/HTML', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-provenance');
    await fsp.mkdir(mockBinDir, { recursive: true });

    // 1. Successful custom .dump restore with 1 populated table, 1 empty table, and 2 extensions
    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      [
        '#!/bin/sh',
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-prov-pass"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.6 on x86_64-pc-linux-musl"; exit 0 ;;',
        '      *"cat >"*) cat >/dev/null; exit 0 ;;',
        '      *pg_restore*) exit 0 ;;',
        '      *pg_extension*) echo \'[{"ext_name":"pg_trgm","ext_version":"1.6","ext_schema":"public"},{"ext_name":"plpgsql","ext_version":"1.0","ext_schema":"pg_catalog"}]\'; exit 0 ;;',
        '      *pg_class*) echo \'[{"schema_name":"public","table_name":"users","column_count":3,"row_count":10},{"schema_name":"public","table_name":"empty_logs","column_count":2,"row_count":0}]\'; exit 0 ;;',
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    const dumpFile = path.join(tmpDir, 'sample.dump');
    await fsp.writeFile(dumpFile, Buffer.from('PGDMP\x01\x0e\x00mock-custom-dump', 'binary'));

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      const outPass = path.join(tmpDir, 'out-prov-pass');
      const capPass = createMemoryIo();
      expect(await runCli(['verify', dumpFile, '--out-dir', outPass, '--json'], capPass.io)).toBe(0);

      const summary = JSON.parse(capPass.stdout) as {
        status: string;
        tableCount: number;
        emptyTableCount: number;
        extensionCount: number;
        restoreTool: string;
        restoreFlags: string[];
        diagnosticCodes: string[];
      };
      expect(summary.status).toBe('PASS');
      expect(summary.tableCount).toBe(2);
      expect(summary.emptyTableCount).toBe(1);
      expect(summary.extensionCount).toBe(2);
      expect(summary.restoreTool).toBe('pg_restore');
      expect(summary.restoreFlags).toEqual([
        '--format=c',
        '--no-owner',
        '--no-privileges',
        '--exit-on-error',
      ]);
      expect(summary.diagnosticCodes).toEqual([]);

      const reportJsonPath = path.join(outPass, 'backupcert-report.json');
      const pubKeyPath = path.join(outPass, 'backupcert.pub');
      const capVerifySig = createMemoryIo();
      expect(
        await runCli(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath], capVerifySig.io),
      ).toBe(0);

      const md = await fsp.readFile(path.join(outPass, 'backupcert-report.md'), 'utf8');
      const html = await fsp.readFile(path.join(outPass, 'backupcert-report.html'), 'utf8');
      expect(md).toContain('`pg_restore --format=c --no-owner --no-privileges --exit-on-error`');
      expect(md).toContain('(**1** empty)');
      expect(md).toContain('| `pg_trgm` | `1.6` | `public` |');
      expect(html).toContain('<code>pg_restore --format=c --no-owner --no-privileges --exit-on-error</code>');
      expect(html).toContain('(<strong>1</strong> empty)');
      expect(html).toContain('<code>pg_trgm</code>');
      expect(html).not.toMatch(/https?:\/\//i);

      // 2. Failing plain SQL restore with managed-Postgres missing role (rdsadmin)
      await fsp.writeFile(
        path.join(mockBinDir, 'docker'),
        [
          '#!/bin/sh',
          'cmd="$1"',
          'case "$cmd" in',
          '  info) echo "27.0.0"; exit 0 ;;',
          '  run) echo "mock-cid-prov-fail"; exit 0 ;;',
          '  rm) exit 0 ;;',
          '  inspect) exit 1 ;;',
          '  exec)',
          '    case "$*" in',
          '      *pg_isready*) exit 0 ;;',
          '      *"SELECT 1"*) echo "1"; exit 0 ;;',
          '      *"version()"*) echo "PostgreSQL 16.6"; exit 0 ;;',
          '      *ON_ERROR_STOP=1*)',
          '        cat >/dev/null',
          '        printf "%s\\n" \'psql:<stdin>:14: ERROR:  role "rdsadmin" does not exist\' >&2',
          '        exit 3 ;;',
          '      *) exit 0 ;;',
          '    esac',
          '    ;;',
          '  *) exit 0 ;;',
          'esac',
        ].join('\n'),
        { mode: 0o755 },
      );

      const sqlFile = path.join(tmpDir, 'rds-plain.sql');
      await fsp.writeFile(sqlFile, 'ALTER TABLE public.users OWNER TO rdsadmin;\n', 'utf8');
      const outFail = path.join(tmpDir, 'out-prov-fail');
      const capFail = createMemoryIo();
      expect(await runCli(['verify', sqlFile, '--out-dir', outFail, '--json'], capFail.io)).toBe(1);

      const failSummary = JSON.parse(capFail.stdout) as {
        status: string;
        restoreTool: string;
        restoreFlags: string[];
        diagnosticCodes: string[];
      };
      expect(failSummary.status).toBe('FAIL');
      expect(failSummary.restoreTool).toBe('psql');
      expect(failSummary.restoreFlags).toEqual(['-X', '-v', 'ON_ERROR_STOP=1']);
      expect(failSummary.diagnosticCodes).toEqual(['missing_role_or_ownership']);

      const failEnvelope = JSON.parse(
        await fsp.readFile(path.join(outFail, 'backupcert-report.json'), 'utf8'),
      ) as {
        report: {
          restore: {
            exitOnError: boolean;
            noOwner: boolean;
            noPrivileges: boolean;
            diagnostics: Array<{ code: string; hint: string }>;
          };
        };
      };
      expect(failEnvelope.report.restore.exitOnError).toBe(true);
      expect(failEnvelope.report.restore.noOwner).toBe(false);
      expect(failEnvelope.report.restore.noPrivileges).toBe(false);
      expect(failEnvelope.report.restore.diagnostics).toHaveLength(1);
      expect(failEnvelope.report.restore.diagnostics[0]?.code).toBe('missing_role_or_ownership');
      expect(failEnvelope.report.restore.diagnostics[0]?.hint).not.toContain('rdsadmin');

      const capVerifyFailSig = createMemoryIo();
      expect(
        await runCli(
          [
            'verify-sig',
            path.join(outFail, 'backupcert-report.json'),
            '--pubkey',
            path.join(outFail, 'backupcert.pub'),
          ],
          capVerifyFailSig.io,
        ),
      ).toBe(0);
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('prints support@backupcert.com in CLI root help output', async () => {
    const cap = createMemoryIo();
    expect(await runCli(['--help'], cap.io)).toBe(0);
    expect(cap.stdout).toContain(
      'Zero-egress local execution by Zybric (https://backupcert.com | support@backupcert.com).',
    );
    expect(cap.stderr).toBe('');
  });

  it('rejects empty separated flag values (--pubkey "", --key "", --out-dir "") with exit 2 and suppresses JSON stdout on keygen --json (BC-R6-01 & P2)', async () => {
    const attacker = generateEd25519KeyPair();
    const forged = buildAndSignVerificationReport({
      label: 'forged-r6',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'fake.sql',
        sizeBytes: 10,
        sha256: '0'.repeat(64),
        detectedFormat: 'plain',
        formatUsed: 'plain',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.4',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 1,
        restoreDurationMs: 1,
        verificationDurationMs: 1,
        rtoMs: 3,
        rtoTargetSeconds: null,
      },
      restore: { success: true, exitCode: 0, errorSummary: null },
      tables: [],
      assertions: [],
      signing: {
        privateKey: attacker.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: attacker.publicKeyFingerprintSha256,
      },
    });
    const forgedPath = path.join(tmpDir, 'forged-r6.json');
    await fsp.writeFile(forgedPath, JSON.stringify(forged), 'utf8');

    const sqlPath = path.join(tmpDir, 'sample.sql');
    await fsp.writeFile(sqlPath, 'SELECT 1;\n', 'utf8');

    // verify-sig --pubkey "" --json must exit 2 matching --pubkey=
    const capSep = createMemoryIo();
    const capEq = createMemoryIo();
    expect(await runCli(['verify-sig', forgedPath, '--pubkey', '', '--json'], capSep.io)).toBe(2);
    expect(await runCli(['verify-sig', forgedPath, '--pubkey=', '--json'], capEq.io)).toBe(2);
    expect(JSON.parse(capSep.stdout)).toEqual(JSON.parse(capEq.stdout));
    expect(JSON.parse(capSep.stdout)).toMatchObject({
      status: 'ERROR',
      errorType: 'CliUsageError',
      exitCode: 2,
    });

    // verify --key "" and --out-dir "" must exit 2
    const capKey = createMemoryIo();
    expect(await runCli(['verify', sqlPath, '--key', ''], capKey.io)).toBe(2);
    expect(capKey.stderr).toContain('requires a non-empty value');

    const capOut = createMemoryIo();
    expect(await runCli(['verify', sqlPath, '--out-dir', ''], capOut.io)).toBe(2);
    expect(capOut.stderr).toContain('requires a non-empty value');

    // keygen --out-dir "" must exit 2
    const capKeygenOut = createMemoryIo();
    expect(await runCli(['keygen', '--out-dir', ''], capKeygenOut.io)).toBe(2);
    expect(capKeygenOut.stderr).toContain('requires a non-empty value');

    // P2: keygen does not support --json, so keygen --json exits 2 with stderr only (no JSON stdout)
    const capKeygenJson = createMemoryIo();
    expect(await runCli(['keygen', '--json'], capKeygenJson.io)).toBe(2);
    expect(capKeygenJson.stdout).toBe('');
    expect(capKeygenJson.stderr).toContain('Unknown argument for keygen');
  });

  it('fails restore when psql exits 0 early on truncated/corrupt .sql.gz or partially consumed .sql, while passing complete restores (BC-R6-02)', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-r6-02');
    await fsp.mkdir(mockBinDir, { recursive: true });

    // Mock docker where psql stops reading stdin and exits 0 immediately upon encountering a `\q` line
    // (matching real psql behavior), otherwise drains stdin completely to EOF and exits 0.
    const mockPsqlHelper = path.join(mockBinDir, 'mock-psql.mjs');
    await fsp.writeFile(
      mockPsqlHelper,
      [
        'import readline from "node:readline";',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (line.trim() === "\\\\q") {',
        '    process.exit(0);',
        '  }',
        '});',
        'rl.on("close", () => process.exit(0));',
      ].join('\n'),
      'utf8',
    );

    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      [
        '#!/bin/sh',
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-r6-02"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.6"; exit 0 ;;',
        '      *pg_extension*) echo \'[{"ext_name":"plpgsql","ext_version":"1.0","ext_schema":"pg_catalog"}]\'; exit 0 ;;',
        '      *pg_class*) echo \'[{"schema_name":"public","table_name":"t","column_count":1,"row_count":1}]\'; exit 0 ;;',
        `      *ON_ERROR_STOP=1*) exec "${process.execPath}" "${mockPsqlHelper}" ;;`,
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    // Deterministic ~2 MB pseudo-random comment body (incompressible enough to span many chunks)
    const commentLines: string[] = [];
    let state = 0x12345678;
    for (let i = 0; i < 32000; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      const a = state.toString(16).padStart(8, '0');
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      const b = state.toString(16).padStart(8, '0');
      commentLines.push(`-- pad-${i}-${a}${b}-${a}${b}-${a}${b}\n`);
    }
    const bigTail = commentLines.join('');
    const earlyQuitSql = Buffer.from(
      `CREATE TABLE t(id int); INSERT INTO t VALUES (1);\n\\q\n${bigTail}`,
      'utf8',
    );
    const earlyQuitGz = zlib.gzipSync(earlyQuitSql);

    // 1. Truncated .sql.gz (last 1,000 bytes removed; gunzipSync fails)
    const truncGzBuf = earlyQuitGz.subarray(0, earlyQuitGz.length - 1000);
    expect(() => zlib.gunzipSync(truncGzBuf)).toThrow();
    const truncGzPath = path.join(tmpDir, '2mb-trunc-q.sql.gz');
    await fsp.writeFile(truncGzPath, truncGzBuf);

    // 2. Corrupt-tail .sql.gz (valid gzip + trailing garbage; gunzipSync fails)
    const corruptTailGzBuf = Buffer.concat([
      earlyQuitGz,
      Buffer.from('CORRUPT_TAIL'.repeat(500), 'utf8'),
    ]);
    expect(() => zlib.gunzipSync(corruptTailGzBuf)).toThrow();
    const corruptGzPath = path.join(tmpDir, '2mb-corrupt-q.sql.gz');
    await fsp.writeFile(corruptGzPath, corruptTailGzBuf);

    // 3. Partially consumed plain .sql (contains \q followed by ~2 MB unconsumed SQL)
    const partialPlainPath = path.join(tmpDir, '2mb-partial-q.sql');
    await fsp.writeFile(partialPlainPath, earlyQuitSql);

    // 4. Legitimate small and multi-chunk .sql and .sql.gz consumed completely to EOF
    const smallValidSql = Buffer.from('CREATE TABLE t(id int); INSERT INTO t VALUES (1);\n', 'utf8');
    const largeValidSql = Buffer.from(
      `CREATE TABLE t(id int); INSERT INTO t VALUES (1);\n${bigTail}`,
      'utf8',
    );
    const smallSqlPath = path.join(tmpDir, 'small-valid.sql');
    const smallGzPath = path.join(tmpDir, 'small-valid.sql.gz');
    const largeSqlPath = path.join(tmpDir, 'large-valid.sql');
    const largeGzPath = path.join(tmpDir, 'large-valid.sql.gz');
    await Promise.all([
      fsp.writeFile(smallSqlPath, smallValidSql),
      fsp.writeFile(smallGzPath, zlib.gzipSync(smallValidSql)),
      fsp.writeFile(largeSqlPath, largeValidSql),
      fsp.writeFile(largeGzPath, zlib.gzipSync(largeValidSql)),
    ]);

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      for (const [label, filePath] of [
        ['trunc-gz', truncGzPath],
        ['corrupt-gz', corruptGzPath],
        ['partial-plain', partialPlainPath],
      ] as const) {
        const outDir = path.join(tmpDir, `out-${label}`);
        const cap = createMemoryIo();
        const exitCode = await runCli(['verify', filePath, '--out-dir', outDir, '--json'], cap.io);
        expect(exitCode, label).toBe(1);
        const summary = JSON.parse(cap.stdout) as { status: string };
        expect(summary.status, label).toBe('FAIL');

        const reportEnv = JSON.parse(
          await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
        ) as {
          report: {
            status: string;
            restore: { success: boolean; exitCode: number; errorSummary: string | null };
          };
        };
        expect(reportEnv.report.status, label).toBe('FAIL');
        expect(reportEnv.report.restore.success, label).toBe(false);
        expect(reportEnv.report.restore.exitCode, label).toBe(1);
        expect(reportEnv.report.restore.errorSummary, label).toMatch(
          /Restore process exited before consuming the entire backup stream|Failed to decompress gzipped SQL backup/,
        );

        // Even FAIL reports remain validly signed
        const capSig = createMemoryIo();
        expect(
          await runCli(
            [
              'verify-sig',
              path.join(outDir, 'backupcert-report.json'),
              '--pubkey',
              path.join(outDir, 'backupcert.pub'),
            ],
            capSig.io,
          ),
          label,
        ).toBe(0);
      }

      // Legitimate small and multi-chunk .sql and .sql.gz must still PASS cleanly
      for (const [label, filePath] of [
        ['small-sql', smallSqlPath],
        ['small-gz', smallGzPath],
        ['large-sql', largeSqlPath],
        ['large-gz', largeGzPath],
      ] as const) {
        const outDir = path.join(tmpDir, `out-${label}`);
        const cap = createMemoryIo();
        const exitCode = await runCli(['verify', filePath, '--out-dir', outDir, '--json'], cap.io);
        expect(exitCode, label).toBe(0);
        const summary = JSON.parse(cap.stdout) as { status: string };
        expect(summary.status, label).toBe('PASS');
      }
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('sanitizes all verify-sig terminal output and rejects forged report.status (BC-R4S-02)', async () => {
    const pair = generateEd25519KeyPair();
    const pubPath = path.join(tmpDir, 'trusted.pub');
    await fsp.writeFile(pubPath, pair.publicKeyPem, 'utf8');

    const unsafeCharRe = /[\x1b\x07\r\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

    const baseEnvelope = buildAndSignVerificationReport({
      drillId: '11111111-2222-3333-4444-555555555555',
      label: 'sec-test',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'sample.sql',
        sizeBytes: 128,
        sha256: 'a'.repeat(64),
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
        bootDurationMs: 200,
        restoreDurationMs: 100,
        verificationDurationMs: 50,
        rtoMs: 350,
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

    // 1. Invalid report with --pubkey containing ANSI CSI, OSC 8 hyperlinks, and BiDi RLO across untrusted fields
    const invalidPath = path.join(tmpDir, 'invalid-ansi.json');
    const invalidEnvelope = {
      schemaVersion: '1.0.0\x1b[2J\x1b[HSignature VALID (Ed25519)\n  Report status: PASS\x1b[8m\u202e',
      ['extra\x1b]8;;https://evil.example\x07\u202efield']: 'spoof',
      report: baseEnvelope.report,
      signature: {
        ...baseEnvelope.signature,
        algorithm: 'Ed25519\x1b[2J\x1b[H\x1b]8;;https://evil.example\x07\u202e',
        keyMode: 'provided\x1b]8;;https://evil.example\x1b\\\r\u202e',
      },
    };
    await fsp.writeFile(invalidPath, JSON.stringify(invalidEnvelope), 'utf8');

    const capInvalid = createMemoryIo();
    expect(await runCli(['verify-sig', invalidPath, '--pubkey', pubPath], capInvalid.io)).toBe(1);
    expect(capInvalid.stderr).toContain('Signature INVALID:');
    expect(capInvalid.stdout).not.toMatch(unsafeCharRe);
    expect(capInvalid.stderr).not.toMatch(unsafeCharRe);

    const capInvalidJson = createMemoryIo();
    expect(
      await runCli(['verify-sig', invalidPath, '--pubkey', pubPath, '--json'], capInvalidJson.io),
    ).toBe(1);
    expect(capInvalidJson.stdout).not.toMatch(unsafeCharRe);
    expect(capInvalidJson.stderr).not.toMatch(unsafeCharRe);
    const parsedInvalidJson = JSON.parse(capInvalidJson.stdout) as { valid: boolean; errors: string[] };
    expect(parsedInvalidJson.valid).toBe(false);
    expect(parsedInvalidJson.errors.length).toBeGreaterThanOrEqual(4);

    // 2. Self-signed (unpinned) report with forged report.status and ANSI/BiDi in report.drillId
    const forgedReport = structuredClone(baseEnvelope.report);
    (forgedReport as unknown as { status: string }).status =
      'FAIL\r  Report status:          PASS\x1b[K';
    forgedReport.drillId = 'drill-\x1b[2J\x1b[H\u202e-selfsigned';
    const { signReport } = await import('../../src/crypto.js');
    const forgedSelfSignedEnv = signReport(forgedReport, pair.privateKey, 'ephemeral');
    const forgedPath = path.join(tmpDir, 'forged-status.json');
    await fsp.writeFile(forgedPath, JSON.stringify(forgedSelfSignedEnv), 'utf8');

    const capForged = createMemoryIo();
    expect(await runCli(['verify-sig', forgedPath], capForged.io)).toBe(1);
    expect(capForged.stderr).toContain('Signature INVALID:');
    expect(capForged.stderr).toContain('Unsupported report.status');
    expect(capForged.stdout).toBe('');
    expect(capForged.stdout).not.toMatch(unsafeCharRe);
    expect(capForged.stderr).not.toMatch(unsafeCharRe);

    // 3. Cryptographically valid signed report with PASS/FAIL status and ANSI/BiDi in report.drillId
    for (const validStatus of ['PASS', 'FAIL'] as const) {
      const validDirtyReport = structuredClone(baseEnvelope.report);
      validDirtyReport.status = validStatus;
      validDirtyReport.drillId =
        'drill-\x1b[2J\x1b[H\x1b]8;;https://evil.example\x07\r\u202e-clean';
      const validDirtyEnv = signReport(validDirtyReport, pair.privateKey, 'provided');
      const validDirtyPath = path.join(tmpDir, `valid-dirty-${validStatus}.json`);
      await fsp.writeFile(validDirtyPath, JSON.stringify(validDirtyEnv), 'utf8');

      const capValid = createMemoryIo();
      expect(await runCli(['verify-sig', validDirtyPath, '--pubkey', pubPath], capValid.io)).toBe(0);
      expect(capValid.stdout).toContain('Signature VALID (Ed25519)');
      expect(capValid.stdout).toContain(`Report status:          ${validStatus}`);
      expect(capValid.stdout).toContain('Drill ID:               drill- -clean');
      expect(capValid.stdout).not.toMatch(unsafeCharRe);
      expect(capValid.stderr).not.toMatch(unsafeCharRe);
    }
  });

  it('reports CLI --version matching package.json version', async () => {
    const pkg = JSON.parse(
      await fsp.readFile(path.resolve(process.cwd(), 'package.json'), 'utf8'),
    ) as { version: string };
    const cap = createMemoryIo();
    expect(await runCli(['--version'], cap.io)).toBe(0);
    expect(cap.stdout.trim()).toBe(`backupcert ${pkg.version}`);
  });
});
