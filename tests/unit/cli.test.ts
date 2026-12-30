import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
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
    // P2 #4: reject leading hyphens in keygen --name
    expect(() => parseCliArgs(['keygen', '--name', '-evil'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['keygen', '--name=-evil'])).toThrow(CliUsageError);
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
    // BC-R8-03: reject C1, BiDi, Unicode line separators, and lone surrogates in --pg-image
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\x9b31m'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\u202e'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\u2066alpine'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\ud800alpine'])).toThrow(
      CliUsageError,
    );
    // P2 #2: reject zero-width chars, BOM, non-ASCII, and surrounding spaces in --pg-image
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\u200b'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgres:16\ufeff'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=\ufeffpostgres:16'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--pg-image=postgr\u0435s:16'])).toThrow(
      CliUsageError,
    );

    // P2: whitespace-only path args, -h as option value, duplicate security flags, and keygen --
    expect(() => parseCliArgs(['verify', 'a.sql', '--out-dir', '   '])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify', 'a.sql', '--key', '   '])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['keygen', '--out-dir', '   '])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify-sig', 'r.json', '--pubkey', '   '])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify-sig', 'r.json', '--pubkey', '-h'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['verify-sig', 'r.json', '--pubkey', 'a.pub', '--pubkey', 'b.pub'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['verify', 'a.sql', '--key', 'a.key', '--key', 'b.key'])).toThrow(
      CliUsageError,
    );
    expect(() =>
      parseCliArgs(['verify', 'a.sql', '--rto-target-seconds', '10', '--rto-target-seconds', '20']),
    ).toThrow(CliUsageError);
    expect(parseCliArgs(['keygen', '--'])).toMatchObject({ command: 'keygen', outDir: '.' });
    expect(() => parseCliArgs(['keygen', '--', 'extra'])).toThrow(CliUsageError);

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
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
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
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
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
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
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
          '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
          '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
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
        '      *"cat >"*) wc -c; exit 0 ;;',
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
          '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
          '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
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
    // (matching real psql behavior), echoes `\echo <msg>` lines to stdout (matching real psql),
    // and otherwise drains stdin completely to EOF and exits 0.
    const mockPsqlHelper = path.join(mockBinDir, 'mock-psql.mjs');
    await fsp.writeFile(
      mockPsqlHelper,
      [
        'import readline from "node:readline";',
        'const args = process.argv.slice(2);',
        'const cArgs = [];',
        'for (let i = 0; i < args.length; i++) { if (args[i] === "-c" && i + 1 < args.length) cArgs.push(args[++i]); }',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  const trimmed = line.trim();',
        '  if (trimmed === "\\\\q") {',
        '    process.exit(0);',
        '  }',
        '  if (line.startsWith("\\\\echo ")) {',
        '    process.stdout.write(line.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '  }',
        '});',
        'rl.on("close", () => {',
        '  for (const c of cArgs) {',
        '    if (c.startsWith("\\\\echo ")) process.stdout.write(c.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '  }',
        '});',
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
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *pg_extension*) echo \'[{"ext_name":"plpgsql","ext_version":"1.0","ext_schema":"pg_catalog"}]\'; exit 0 ;;',
        '      *pg_class*) echo \'[{"schema_name":"public","table_name":"t","column_count":1,"row_count":1}]\'; exit 0 ;;',
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
        `      *ON_ERROR_STOP=1*) exec "${process.execPath}" "${mockPsqlHelper}" "$@" ;;`,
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
          /Restore process exited before consuming the entire backup stream|Restore process exited without confirming end-of-stream EOF sentinel|Failed to decompress gzipped SQL backup|Disallowed psql meta-command/,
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

  it('blocks OS 64 KiB pipe-buffer \\q bypass, unterminated COPY, and .dump/.tar container size mismatch while passing valid restores with large stdout (BC-R8-01)', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-r8-01');
    await fsp.mkdir(mockBinDir, { recursive: true });

    const mockPsqlHelper = path.join(mockBinDir, 'mock-psql-r8.mjs');
    await fsp.writeFile(
      mockPsqlHelper,
      [
        'import readline from "node:readline";',
        'const args = process.argv.slice(2);',
        'const cArgs = [];',
        'for (let i = 0; i < args.length; i++) { if (args[i] === "-c" && i + 1 < args.length) cArgs.push(args[++i]); }',
        'const rl = readline.createInterface({ input: process.stdin });',
        'let inCopy = false;',
        'rl.on("line", (line) => {',
        '  if (inCopy) {',
        '    if (line === "\\\\.") { inCopy = false; }',
        '    return;',
        '  }',
        '  const trimmed = line.trim();',
        '  if (/^COPY\\b.*FROM\\s+stdin;/i.test(trimmed)) {',
        '    inCopy = true;',
        '    return;',
        '  }',
        '  if (trimmed === "\\\\q") {',
        '    process.exit(0);',
        '  }',
        '  if (trimmed.includes("BROKEN_SQL")) {',
        '    process.stderr.write("ERROR: syntax error\\n");',
        '    process.exit(3);',
        '  }',
        '  if (trimmed === "-- EMIT_HUGE_STDOUT") {',
        '    process.stdout.write("INSERT 0 1\\n".repeat(16000));',
        '    return;',
        '  }',
        '  if (line.startsWith("\\\\echo ")) {',
        '    process.stdout.write(line.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '  }',
        '});',
        'rl.on("close", () => {',
        '  for (const c of cArgs) {',
        '    if (c.startsWith("\\\\echo ")) process.stdout.write(c.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '  }',
        '});',
      ].join('\n'),
      'utf8',
    );

    const truncateFlagFile = path.join(tmpDir, 'truncate-transfer.flag');
    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      [
        '#!/bin/sh',
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-r8-01"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *pg_extension*) echo \'[]\'; exit 0 ;;',
        '      *pg_class*) echo \'[{"schema_name":"public","table_name":"t","column_count":1,"row_count":1}]\'; exit 0 ;;',
        '      *"cat >"*)',
        `        if [ -f "${truncateFlagFile}" ]; then cat >/dev/null; echo "5"; exit 0; fi`,
        '        wc -c; exit 0 ;;',
        '      *pg_restore*) exit 0 ;;',
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
        `      *ON_ERROR_STOP=1*) exec "${process.execPath}" "${mockPsqlHelper}" "$@" ;;`,
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    const makeEarlyQuitSql = (tailBytes: number, prefixBytes = 0): Buffer => {
      const prefix = prefixBytes > 0 ? '-- ok\n'.repeat(Math.ceil(prefixBytes / 6)) : '';
      const line = 'BROKEN_SQL;\n';
      const repeats = Math.max(1, Math.ceil(tailBytes / line.length));
      return Buffer.from(`${prefix}CREATE TABLE t(id int);\n\\q\n${line.repeat(repeats)}`, 'utf8');
    };

    const attackCases: Array<[string, Buffer]> = [
      ['q-100b.sql', makeEarlyQuitSql(100)],
      ['q-16k.sql', makeEarlyQuitSql(16 * 1024)],
      ['q-60k.sql', makeEarlyQuitSql(60 * 1024)],
      ['q-300k-tail-10k.sql', makeEarlyQuitSql(10 * 1024, 300 * 1024)],
      ['q-100b.sql.gz', zlib.gzipSync(makeEarlyQuitSql(100))],
      ['q-16k.sql.gz', zlib.gzipSync(makeEarlyQuitSql(16 * 1024))],
      ['q-60k.sql.gz', zlib.gzipSync(makeEarlyQuitSql(60 * 1024))],
      [
        'unterminated-copy.sql',
        Buffer.from('CREATE TABLE t(id int);\nCOPY public.t FROM stdin;\n1\n', 'utf8'),
      ],
    ];

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      for (const [name, buf] of attackCases) {
        const f = path.join(tmpDir, name);
        await fsp.writeFile(f, buf);
        const outDir = path.join(tmpDir, `out-${name}`);
        const cap = createMemoryIo();
        const code = await runCli(['verify', f, '--out-dir', outDir, '--json'], cap.io);
        expect(code, name).toBe(1);
        const summary = JSON.parse(cap.stdout) as { status: string };
        expect(summary.status, name).toBe('FAIL');

        const reportEnv = JSON.parse(
          await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
        ) as { report: { status: string; restore: { success: boolean; errorSummary: string | null } } };
        expect(reportEnv.report.status, name).toBe('FAIL');
        expect(reportEnv.report.restore.success, name).toBe(false);
        expect(reportEnv.report.restore.errorSummary, name).toMatch(
          /EOF sentinel|consuming the entire backup stream|Disallowed psql meta-command|Unterminated COPY/,
        );
      }

      // Valid SQL producing > 160 KiB of stdout before the trailing sentinel must PASS (rolling tail window)
      const validLargeOutSql = path.join(tmpDir, 'valid-huge-stdout.sql');
      await fsp.writeFile(
        validLargeOutSql,
        'CREATE TABLE t(id int);\n-- EMIT_HUGE_STDOUT\nINSERT INTO t VALUES (1);\n',
        'utf8',
      );
      const capValid = createMemoryIo();
      expect(
        await runCli(
          ['verify', validLargeOutSql, '--out-dir', path.join(tmpDir, 'out-valid-huge-stdout'), '--json'],
          capValid.io,
        ),
      ).toBe(0);
      expect((JSON.parse(capValid.stdout) as { status: string }).status).toBe('PASS');

      // .dump and .tar transfer byte-size mismatch inside container must FAIL cleanly
      const dumpFile = path.join(tmpDir, 'size-mismatch.dump');
      await fsp.writeFile(dumpFile, Buffer.from('PGDMP\x01\x0e\x00custom-payload-bytes', 'binary'));
      const tarHeader = Buffer.alloc(512, 0);
      tarHeader.write('toc.dat', 0, 'ascii');
      tarHeader.write('0000644\0', 100, 'ascii');
      tarHeader.write('0000000\0', 108, 'ascii');
      tarHeader.write('0000000\0', 116, 'ascii');
      tarHeader.write('00000000005\0', 124, 'ascii');
      tarHeader.write('00000000000\0', 136, 'ascii');
      tarHeader.fill(0x20, 148, 156);
      tarHeader[156] = '0'.charCodeAt(0);
      tarHeader.write('ustar\0', 257, 'ascii');
      tarHeader.write('00', 263, 'ascii');
      let tarChksum = 0;
      for (let i = 0; i < 512; i++) tarChksum += tarHeader[i] ?? 0;
      tarHeader.write(`${tarChksum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');
      const tarPayloadBlock = Buffer.alloc(512, 0);
      tarPayloadBlock.write('PGDMP', 0, 'ascii');
      const tarFile = path.join(tmpDir, 'size-mismatch.tar');
      await fsp.writeFile(tarFile, Buffer.concat([tarHeader, tarPayloadBlock, Buffer.alloc(1024, 0)]));

      await fsp.writeFile(truncateFlagFile, '1', 'utf8');
      for (const [label, filePath] of [
        ['dump-mismatch', dumpFile],
        ['tar-mismatch', tarFile],
      ] as const) {
        const outDir = path.join(tmpDir, `out-${label}`);
        const cap = createMemoryIo();
        expect(await runCli(['verify', filePath, '--out-dir', outDir, '--json'], cap.io), label).toBe(
          1,
        );
        expect((JSON.parse(cap.stdout) as { status: string }).status, label).toBe('FAIL');
        const env = JSON.parse(
          await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
        ) as { report: { restore: { errorSummary: string | null } } };
        expect(env.report.restore.errorSummary, label).toContain('size mismatch inside container');
      }
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('prevents BC-R8-02 inventory alias/shadow bypass end-to-end and omits rawSchema/rawTable from emitted reports', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-r8-02');
    await fsp.mkdir(mockBinDir, { recursive: true });
    const mockPsqlHelper = path.join(mockBinDir, 'mock-psql-r8-02.mjs');
    await fsp.writeFile(
      mockPsqlHelper,
      [
        'import readline from "node:readline";',
        'const args = process.argv.slice(2);',
        'const cArgs = [];',
        'for (let i = 0; i < args.length; i++) { if (args[i] === "-c" && i + 1 < args.length) cArgs.push(args[++i]); }',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (line.startsWith("\\\\echo ")) process.stdout.write(line.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '});',
        'rl.on("close", () => {',
        '  for (const c of cArgs) {',
        '    if (c.startsWith("\\\\echo ")) process.stdout.write(c.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '  }',
        '  process.exit(0);',
        '});',
      ].join('\n'),
      'utf8',
    );
    const inventoryJson = JSON.stringify([
      { schema_name: 'public', table_name: '\x1b[31musers', column_count: 1, row_count: 500 },
      { schema_name: 'public', table_name: 'users', column_count: 1, row_count: 0 },
      { schema_name: 'public\u202e', table_name: '\u202eorders', column_count: 2, row_count: 900 },
    ]);
    const invPath = path.join(tmpDir, 'inv-r8-02.json');
    await fsp.writeFile(invPath, inventoryJson, 'utf8');
    await fsp.writeFile(
      path.join(mockBinDir, 'docker'),
      [
        '#!/bin/sh',
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-r8-02"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *pg_extension*) echo \'[]\'; exit 0 ;;',
        `      *pg_class*) cat "${invPath}"; exit 0 ;;`,
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
        `      *ON_ERROR_STOP=1*) exec "${process.execPath}" "${mockPsqlHelper}" "$@" ;;`,
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    const sqlPath = path.join(tmpDir, 'shadow.sql');
    await fsp.writeFile(sqlPath, 'SELECT 1;\n', 'utf8');
    const outDir = path.join(tmpDir, 'out-r8-02');

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${mockBinDir}${path.delimiter}${prevPath}`;
    try {
      const cap = createMemoryIo();
      const code = await runCli(
        [
          'verify',
          sqlPath,
          '--assert-rows',
          'users>=100',
          '--assert-rows',
          'orders>=100',
          '--out-dir',
          outDir,
          '--json',
        ],
        cap.io,
      );
      expect(code).toBe(1);
      const summary = JSON.parse(cap.stdout) as { status: string; assertionsPassed: number };
      expect(summary.status).toBe('FAIL');
      expect(summary.assertionsPassed).toBe(0);

      for (const file of ['backupcert-report.json', 'backupcert-report.md', 'backupcert-report.html']) {
        const content = await fsp.readFile(path.join(outDir, file), 'utf8');
        expect(content, file).not.toContain('\x1b');
        expect(content, file).not.toContain('\u202e');
        expect(content, file).not.toContain('rawSchema');
        expect(content, file).not.toContain('rawTable');
      }

      const reportEnv = JSON.parse(
        await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
      ) as {
        report: {
          inventory: { schemaCount: number };
          assertions: Array<{ name: string; passed: boolean; actual: number | null }>;
        };
      };
      expect(reportEnv.report.inventory.schemaCount).toBe(2);
      expect(reportEnv.report.assertions[0]).toMatchObject({
        name: 'public.users>=100',
        passed: false,
        actual: 0,
      });
      expect(reportEnv.report.assertions[1]).toMatchObject({
        name: 'public.orders>=100',
        passed: false,
        actual: null,
      });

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
      ).toBe(0);
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('sanitizes keygen, verify text, and verify --json stdout/stderr against ANSI/C1/BiDi/newline spoofing and rejects C1/BiDi --pg-image (BC-R8-03)', async () => {
    const unsafeControlOrBidiRe =
      /[\x00-\x08\x0b\x0c\x0d\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

    // 1. keygen with ANSI/C1/BiDi/newline in --out-dir
    const dirtyKeyDir = path.join(tmpDir, 'k-\x1b[31mRED\x1b[0m-\u202eBIDI-\x9b31m\nSPOOFED_LINE');
    const capKeygen = createMemoryIo();
    expect(await runCli(['keygen', '--out-dir', dirtyKeyDir], capKeygen.io)).toBe(0);
    expect(capKeygen.stdout).not.toMatch(unsafeControlOrBidiRe);
    expect(capKeygen.stderr).not.toMatch(unsafeControlOrBidiRe);
    expect(capKeygen.stdout).not.toContain('\nSPOOFED_LINE');

    // 2. --pg-image with C1/BiDi must fail at preflight with exit 2 and sanitized stderr
    const sqlPath = path.join(tmpDir, 'clean.sql');
    await fsp.writeFile(sqlPath, 'SELECT 1;\n', 'utf8');
    const capBadImg = createMemoryIo();
    expect(
      await runCli(['verify', sqlPath, '--pg-image', 'postgres:16\x9b31m\u202e'], capBadImg.io),
    ).toBe(2);
    expect(capBadImg.stderr).not.toMatch(unsafeControlOrBidiRe);

    // Mock docker for verify text & --json tests
    const mockBinDir = path.join(tmpDir, 'mock-bin-r8-03');
    await fsp.mkdir(mockBinDir, { recursive: true });
    const mockPsqlHelper = path.join(mockBinDir, 'mock-psql-r8-03.mjs');
    await fsp.writeFile(
      mockPsqlHelper,
      [
        'import readline from "node:readline";',
        'const args = process.argv.slice(2);',
        'const cArgs = [];',
        'for (let i = 0; i < args.length; i++) { if (args[i] === "-c" && i + 1 < args.length) cArgs.push(args[++i]); }',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (line.startsWith("\\\\echo ")) process.stdout.write(line.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '});',
        'rl.on("close", () => {',
        '  for (const c of cArgs) {',
        '    if (c.startsWith("\\\\echo ")) process.stdout.write(c.slice(6).replace(/:ON_ERROR_STOP\\b/g, "1") + "\\n");',
        '  }',
        '  process.exit(0);',
        '});',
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
        '  run) echo "mock-cid-r8-03"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.10"; exit 0 ;;',
        '      *pg_extension*) echo \'[]\'; exit 0 ;;',
        '      *pg_class*) echo \'[]\'; exit 0 ;;',
        '      *"-X -q"*) awk \'/^\\\\echo bc_ack_/ { print $2 }\'; exit 0 ;;',
        `      *ON_ERROR_STOP=1*) exec "${process.execPath}" "${mockPsqlHelper}" "$@" ;;`,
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
      // 3. verify text mode FAIL run with malicious --out-dir attempting to spoof PASS line
      const spoofOutDir = path.join(
        tmpDir,
        'dir\x1b[2J\x1b[H\nBackupCert Verification PASS\n\u202e\x9b31m',
      );
      const capTextFail = createMemoryIo();
      const textCode = await runCli(
        ['verify', sqlPath, '--assert-rows', 'missing>=1', '--out-dir', spoofOutDir],
        capTextFail.io,
      );
      expect(textCode).toBe(1);
      expect(capTextFail.stdout).toContain('BackupCert Verification FAIL');
      expect(capTextFail.stdout.split('\n')).not.toContain('BackupCert Verification PASS');
      expect(capTextFail.stdout).not.toMatch(unsafeControlOrBidiRe);
      expect(capTextFail.stderr).not.toMatch(unsafeControlOrBidiRe);

      // 4. verify --json with malicious --label and --out-dir
      const jsonOutDir = path.join(tmpDir, 'jout-\u202e\x9b31m\x1b[31m');
      const capJson = createMemoryIo();
      const jsonCode = await runCli(
        ['verify', sqlPath, '--label', 'lbl\x9b32m\u202e\x1b[31m', '--out-dir', jsonOutDir, '--json'],
        capJson.io,
      );
      expect(jsonCode).toBe(0);
      expect(capJson.stdout).not.toMatch(unsafeControlOrBidiRe);
      expect(capJson.stderr).not.toMatch(unsafeControlOrBidiRe);
      const parsedJson = JSON.parse(capJson.stdout) as { status: string; label: string };
      expect(parsedJson.status).toBe('PASS');
      expect(parsedJson.label).toBe('lbl');

    // Verify emitted report signature remains valid
      const capSig = createMemoryIo();
      expect(
        await runCli(
          [
            'verify-sig',
            path.join(jsonOutDir, 'backupcert-report.json'),
            '--pubkey',
            path.join(jsonOutDir, 'backupcert.pub'),
          ],
          capSig.io,
        ),
      ).toBe(0);
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('blocks all BC-R6B-02 vectors (truncated tx, \\unset/re-\\set ON_ERROR_STOP, >64 KiB \\! sentinel theft, exit-0 truncated stderr ERROR) while passing valid no-semicolon SQL and pg_dump \\restrict + COPY', async () => {
    const mockBinDir = path.join(tmpDir, 'mock-bin-r6b-02');
    await fsp.mkdir(mockBinDir, { recursive: true });
    const capturedStdinPath = path.join(tmpDir, 'r6b02-last-stdin.txt');

    // Realistic mock psql supporting:
    // - \restrict <key> / \unrestrict <key> locking (enabling supportsRestrict=true)
    // - -f - followed by -c "DISCARD ALL;" and -c "\echo <sentinel> :ON_ERROR_STOP"
    // - Open transaction tracking (BEGIN -> DISCARD ALL fails with PG error)
    // - Simulated exit-0 raw stderr ERROR after >2 MiB of NOTICE lines
    const mockPsqlHelper = path.join(mockBinDir, 'mock-psql-r6b02.mjs');
    await fsp.writeFile(
      mockPsqlHelper,
      [
        'import fs from "node:fs";',
        'const args = process.argv.slice(2);',
        'const cArgs = [];',
        'for (let i = 0; i < args.length; i++) {',
        '  if (args[i] === "-c" && i + 1 < args.length) cArgs.push(args[++i]);',
        '}',
        'const input = fs.readFileSync(0, "utf8");',
        `if (args.includes("ON_ERROR_STOP=1")) fs.writeFileSync(${JSON.stringify(capturedStdinPath)}, input, "utf8");`,
        'const onErrorStopFlag = args.includes("ON_ERROR_STOP=1");',
        'let onErrorStop = onErrorStopFlag ? "1" : "off";',
        'let restrictKey = null;',
        'let inTx = false;',
        'let inCopy = false;',
        'const runCmd = (line) => {',
        '  if (inCopy) {',
        '    if (line === "\\\\.") { inCopy = false; }',
        '    return 0;',
        '  }',
        '  const trimmed = line.trim();',
        '  if (trimmed.length === 0 || trimmed.startsWith("--")) return 0;',
        '  if (trimmed.startsWith("\\\\")) {',
        '    if (restrictKey !== null) {',
        '      const m = /^\\\\unrestrict\\s+(\\S+)$/.exec(trimmed);',
        '      if (m && m[1] === restrictKey) { restrictKey = null; return 0; }',
        '      process.stderr.write("psql:<stdin>:1: error: backslash commands are restricted; only \\\\unrestrict is allowed\\n");',
        '      return onErrorStop === "1" ? 3 : 0;',
        '    }',
        '    const rm = /^\\\\restrict\\s+(\\S+)$/.exec(trimmed);',
        '    if (rm) { restrictKey = rm[1]; return 0; }',
        '    if (trimmed.startsWith("\\\\echo ")) {',
        '      process.stdout.write(trimmed.slice(6).replace(/:ON_ERROR_STOP\\b/g, onErrorStop) + "\\n");',
        '      return 0;',
        '    }',
        '    return 0;',
        '  }',
        '  if (/^COPY\\b[^\\\']*\\bFROM\\s+stdin;/i.test(trimmed)) { inCopy = true; return 0; }',
        '  if (/^BEGIN\\b/i.test(trimmed)) { inTx = true; return 0; }',
        '  if (/^COMMIT\\b/i.test(trimmed)) { inTx = false; return 0; }',
        '  if (/^DISCARD\\s+ALL\\b/i.test(trimmed)) {',
        '    if (inTx) {',
        '      process.stderr.write("ERROR:  DISCARD ALL cannot run inside a transaction block\\n");',
        '      return 1;',
        '    }',
        '    process.stdout.write("DISCARD ALL\\n");',
        '    return 0;',
        '  }',
        '  if (trimmed.includes("SIMULATE_TRUNCATED_STDERR_ERROR_EXIT_0")) {',
        '    const notice = "NOTICE:  benign padding line for buffer fill 0123456789abcdef\\n";',
        '    const chunk = notice.repeat(500);',
        '    for (let k = 0; k < 80; k++) fs.writeSync(2, chunk);',
        '    fs.writeSync(2, "psql:<stdin>:40001: ERROR:  hidden error past 2 MiB capture limit\\n");',
        '    return 0;',
        '  }',
        '  if (trimmed.includes("SIMULATE_SILENT_EARLY_EXIT_0")) {',
        '    process.exit(0);',
        '  }',
        '  return 0;',
        '};',
        'for (const line of input.split(/\\r?\\n/)) {',
        '  const rc = runCmd(line);',
        '  if (rc !== 0) process.exit(rc);',
        '}',
        'for (const c of cArgs) {',
        '  const rc = runCmd(c);',
        '  if (rc !== 0) process.exit(rc);',
        '}',
        'process.exit(0);',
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
        '  run) echo "mock-cid-r6b-02"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 17.6"; exit 0 ;;',
        '      *pg_extension*) echo \'[]\'; exit 0 ;;',
        '      *pg_class*) echo \'[{"schema_name":"public","table_name":"users","column_count":1,"row_count":1}]\'; exit 0 ;;',
        `      *psql*) exec "${process.execPath}" "${mockPsqlHelper}" "$@" ;;`,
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
      const failVectors: Array<[string, string, RegExp]> = [
        [
          'cTruncTx.sql',
          'BEGIN;\nCREATE TABLE public.users (id int);\nINSERT INTO public.users VALUES (1);\n',
          /DISCARD ALL cannot run inside a transaction block/,
        ],
        [
          'cUnset.sql',
          '\\unset ON_ERROR_STOP\nCREATE TABLE public.users (id int);\nBROKEN SYNTAX HERE;\n',
          /Disallowed psql meta-command "\\unset"/,
        ],
        [
          'cUnsetReSet.sql',
          '\\unset ON_ERROR_STOP\nBROKEN SYNTAX HERE;\n\\set ON_ERROR_STOP 1\n',
          /Disallowed psql meta-command "\\unset"/,
        ],
        [
          'cSteal.sql',
          `\\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*"'\n\\q\n${'-- pad\n'.repeat(18000)}BROKEN SQL;\n`,
          /Disallowed psql meta-command "\\!"/,
        ],
        [
          'cTruncatedStderrErr.sql',
          'SELECT 1; -- SIMULATE_TRUNCATED_STDERR_ERROR_EXIT_0\n',
          /exited 0 despite PostgreSQL ERROR\/FATAL\/PANIC/,
        ],
        [
          'cSilentEarlyExit.sql',
          'SELECT 1; -- SIMULATE_SILENT_EARLY_EXIT_0\n',
          /EOF sentinel|consuming the entire backup stream/,
        ],
        [
          'cDecimalDotEscapePoC.sql',
          "SELECT 1.e'\\' \\r\n\\! sh -c 'echo pwned'\n\\q\n'\nBROKEN SYNTAX HERE;\n",
          /Disallowed psql meta-command/,
        ],
      ];

      for (const [name, content, expectedErrRe] of failVectors) {
        const f = path.join(tmpDir, name);
        await fsp.writeFile(f, content, 'utf8');
        const outDir = path.join(tmpDir, `out-${name}`);
        const cap = createMemoryIo();
        expect(await runCli(['verify', f, '--out-dir', outDir, '--json'], cap.io), name).toBe(1);
        const reportEnv = JSON.parse(
          await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
        ) as { report: { status: string; restore: { success: boolean; errorSummary: string | null } } };
        expect(reportEnv.report.status, name).toBe('FAIL');
        expect(reportEnv.report.restore.success, name).toBe(false);
        expect(reportEnv.report.restore.errorSummary, name).toMatch(expectedErrRe);
      }

      // Valid SQL without trailing semicolon (cNoSemi) must PASS and stdin must NEVER contain the EOF sentinel
      const noSemiPath = path.join(tmpDir, 'cNoSemi.sql');
      await fsp.writeFile(noSemiPath, "CREATE TABLE public.users (id int);\nSELECT 'ok'", 'utf8');
      const noSemiOut = path.join(tmpDir, 'out-cNoSemi');
      const capNoSemi = createMemoryIo();
      expect(await runCli(['verify', noSemiPath, '--out-dir', noSemiOut, '--json'], capNoSemi.io)).toBe(0);
      expect((JSON.parse(capNoSemi.stdout) as { status: string }).status).toBe('PASS');
      const capturedNoSemiStdin = await fsp.readFile(capturedStdinPath, 'utf8');
      expect(capturedNoSemiStdin).toMatch(/^\\restrict [0-9a-f]{32}\n/);
      expect(capturedNoSemiStdin).toMatch(/\n\\unrestrict [0-9a-f]{32}\n$/);
      expect(capturedNoSemiStdin).not.toContain('backupcert_eof_');

      // Legitimate PG 16.10+/17.6+/18+/19+ pg_dump with native \restrict/\unrestrict and COPY data containing meta-command strings must PASS
      const pgDumpPath = path.join(tmpDir, 'pgdump17-restrict.sql');
      const pgDumpSql = [
        '-- PostgreSQL database dump',
        '\\restrict DumpKeyAlphaNum1234567890',
        'SET standard_conforming_strings = on;',
        'CREATE TABLE public.users (id int, note text);',
        'COPY public.users (id, note) FROM stdin;',
        '1\t\\! echo not_a_command',
        '2\t\\q and \\unset ON_ERROR_STOP',
        '3\t\\\\. literal backslash dot',
        '\\.',
        '\\unrestrict DumpKeyAlphaNum1234567890',
        '',
      ].join('\n');
      await fsp.writeFile(pgDumpPath, pgDumpSql, 'utf8');
      const pgDumpOut = path.join(tmpDir, 'out-pgdump17');
      const capDump = createMemoryIo();
      expect(await runCli(['verify', pgDumpPath, '--out-dir', pgDumpOut, '--json'], capDump.io)).toBe(0);
      expect((JSON.parse(capDump.stdout) as { status: string }).status).toBe('PASS');
      const capturedDumpStdin = await fsp.readFile(capturedStdinPath, 'utf8');
      expect(capturedDumpStdin).not.toContain('\\restrict DumpKeyAlphaNum1234567890');
      expect(capturedDumpStdin).not.toContain('backupcert_eof_');

      // Same pg_dump gzipped (.sql.gz) must also PASS
      const pgDumpGzPath = path.join(tmpDir, 'pgdump17-restrict.sql.gz');
      await fsp.writeFile(pgDumpGzPath, zlib.gzipSync(Buffer.from(pgDumpSql, 'utf8')));
      const pgDumpGzOut = path.join(tmpDir, 'out-pgdump17-gz');
      const capDumpGz = createMemoryIo();
      expect(
        await runCli(['verify', pgDumpGzPath, '--out-dir', pgDumpGzOut, '--json'], capDumpGz.io),
      ).toBe(0);
      expect((JSON.parse(capDumpGz.stdout) as { status: string }).status).toBe('PASS');

      // Modern mode: legitimate DO LANGUAGE "plpgsql"$t$ ... ' ... $t$; and non-stdin COPY WHERE ... FROM stdin inside pg_dump \restrict/\unrestrict must PASS
      const modernLegitPath = path.join(tmpDir, 'modern-legit-r1.sql');
      await fsp.writeFile(
        modernLegitPath,
        [
          '\\restrict LegitR1Key999',
          'CREATE TABLE public.t (stdin int);',
          "COPY public.t FROM '/dev/null' WHERE 1 IS DISTINCT FROM stdin;",
          'DO LANGUAGE "plpgsql"$t$ BEGIN PERFORM 1; -- \'',
          ' END $t$;',
          '\\unrestrict LegitR1Key999',
          '',
        ].join('\n'),
        'utf8',
      );
      const capModernLegit = createMemoryIo();
      expect(
        await runCli(
          ['verify', modernLegitPath, '--out-dir', path.join(tmpDir, 'out-modern-legit'), '--json'],
          capModernLegit.io,
        ),
      ).toBe(0);
      expect((JSON.parse(capModernLegit.stdout) as { status: string }).status).toBe('PASS');
    } finally {
      process.env.PATH = prevPath;
    }

    // Unpatched legacy psql without native \restrict (probePsqlRestrictSupport() === false):
    // MUST fail closed immediately on plain SQL / .sql.gz WITHOUT spawning the restore psql command,
    // surface CVE-2025-8714 upgrade / -Fc / -Ft guidance, record accurate backup SHA-256/sizeBytes,
    // and keep custom .dump (pg_restore) restores completely unaffected (R2-P0-1 structural fix).
    const legacyBinDir = path.join(tmpDir, 'mock-bin-r6b-02-legacy');
    await fsp.mkdir(legacyBinDir, { recursive: true });
    const legacyRestoreSpawnedMarker = path.join(tmpDir, 'r6b02-legacy-restore-spawned.flag');
    const legacyPsqlHelper = path.join(legacyBinDir, 'mock-psql-legacy.mjs');
    await fsp.writeFile(
      legacyPsqlHelper,
      [
        'import fs from "node:fs";',
        'const args = process.argv.slice(2);',
        'const input = fs.readFileSync(0, "utf8");',
        // Legacy psql without \restrict prints BOTH markers on probe so probePsqlRestrictSupport returns false
        'if (!args.includes("ON_ERROR_STOP=1")) {',
        '  for (const line of input.split(/\\r?\\n/)) {',
        '    if (line.startsWith("\\\\echo ")) process.stdout.write(line.slice(6) + "\\n");',
        '  }',
        '  process.exit(0);',
        '}',
        // Restore psql MUST NEVER be spawned when supportsRestrict === false!
        `fs.writeFileSync(${JSON.stringify(legacyRestoreSpawnedMarker)}, "SPAWNED", "utf8");`,
        'process.exit(0);',
      ].join('\n'),
      'utf8',
    );
    await fsp.writeFile(
      path.join(legacyBinDir, 'docker'),
      [
        '#!/bin/sh',
        'cmd="$1"',
        'case "$cmd" in',
        '  info) echo "27.0.0"; exit 0 ;;',
        '  run) echo "mock-cid-r6b-02-legacy"; exit 0 ;;',
        '  rm) exit 0 ;;',
        '  inspect) exit 1 ;;',
        '  exec)',
        '    case "$*" in',
        '      *pg_isready*) exit 0 ;;',
        '      *"SELECT 1"*) echo "1"; exit 0 ;;',
        '      *"version()"*) echo "PostgreSQL 16.4"; exit 0 ;;',
        '      *pg_extension*) echo \'[]\'; exit 0 ;;',
        '      *pg_class*) echo \'[{"schema_name":"public","table_name":"t","column_count":1,"row_count":1}]\'; exit 0 ;;',
        '      *"cat >"*) wc -c; exit 0 ;;',
        '      *pg_restore*) exit 0 ;;',
        `      *psql*) exec "${process.execPath}" "${legacyPsqlHelper}" "$@" ;;`,
        '      *) exit 0 ;;',
        '    esac',
        '    ;;',
        '  *) exit 0 ;;',
        'esac',
      ].join('\n'),
      { mode: 0o755 },
    );

    process.env.PATH = `${legacyBinDir}${path.delimiter}${prevPath}`;
    try {
      const legacyPlainSql = Buffer.from(
        "SELECT 1.e'\\' \\r\n\\! sh -c 'echo pwned'\n\\q\n'\nBROKEN SYNTAX HERE;\n",
        'utf8',
      );
      const legacyBenignSql = Buffer.from('CREATE TABLE public.t (id int);\nINSERT INTO public.t VALUES (1);\n', 'utf8');
      const legacyPlainGz = zlib.gzipSync(legacyBenignSql);

      const legacyPlainPath = path.join(tmpDir, 'legacy-r2-poc.sql');
      const legacyBenignPath = path.join(tmpDir, 'legacy-benign.sql');
      const legacyGzPath = path.join(tmpDir, 'legacy-benign.sql.gz');
      await Promise.all([
        fsp.writeFile(legacyPlainPath, legacyPlainSql),
        fsp.writeFile(legacyBenignPath, legacyBenignSql),
        fsp.writeFile(legacyGzPath, legacyPlainGz),
      ]);

      for (const [label, filePath, expectedBuf] of [
        ['legacy-r2-poc-sql', legacyPlainPath, legacyPlainSql],
        ['legacy-benign-sql', legacyBenignPath, legacyBenignSql],
        ['legacy-benign-gz', legacyGzPath, legacyPlainGz],
      ] as const) {
        const outDir = path.join(tmpDir, `out-${label}`);
        const cap = createMemoryIo();
        expect(await runCli(['verify', filePath, '--out-dir', outDir, '--json'], cap.io), label).toBe(1);
        const reportPath = path.join(outDir, 'backupcert-report.json');
        const env = JSON.parse(await fsp.readFile(reportPath, 'utf8')) as {
          report: {
            status: string;
            backup: { sizeBytes: number; sha256: string };
            restore: {
              success: boolean;
              exitCode: number | null;
              errorSummary: string | null;
              diagnostics?: Array<{ code: string; hint: string }>;
            };
          };
        };
        expect(env.report.status, label).toBe('FAIL');
        expect(env.report.restore.success, label).toBe(false);
        expect(env.report.restore.exitCode, label).toBe(1);
        expect(env.report.restore.errorSummary, label).toContain('CVE-2025-8714');
        expect(env.report.restore.errorSummary, label).toContain('\\restrict');
        expect(env.report.restore.errorSummary, label).toContain('--pg-image');
        expect(env.report.restore.errorSummary, label).toContain('pg_dump -Fc');
        expect(env.report.restore.diagnostics?.map((d) => d.code), label).toEqual(['pg_version_mismatch']);
        expect(env.report.backup.sizeBytes, label).toBe(expectedBuf.length);
        expect(env.report.backup.sha256, label).toBe(
          crypto.createHash('sha256').update(expectedBuf).digest('hex'),
        );
        // Verify restore psql exec was NEVER spawned!
        await expect(fsp.lstat(legacyRestoreSpawnedMarker)).rejects.toThrow();
        // Emitted FAIL report must still pass offline verify-sig
        const capSig = createMemoryIo();
        expect(
          await runCli(
            ['verify-sig', reportPath, '--pubkey', path.join(outDir, 'backupcert.pub')],
            capSig.io,
          ),
          label,
        ).toBe(0);
      }

      // Custom .dump format MUST still succeed via pg_restore on the same unpatched image
      const customDumpOnLegacy = path.join(tmpDir, 'legacy-custom.dump');
      await fsp.writeFile(customDumpOnLegacy, Buffer.from('PGDMP\x01\x0e\x00custom-payload', 'binary'));
      const capLegacyDump = createMemoryIo();
      expect(
        await runCli(
          ['verify', customDumpOnLegacy, '--out-dir', path.join(tmpDir, 'out-legacy-custom-dump'), '--json'],
          capLegacyDump.io,
        ),
      ).toBe(0);
      expect((JSON.parse(capLegacyDump.stdout) as { status: string }).status).toBe('PASS');
      await expect(fsp.lstat(legacyRestoreSpawnedMarker)).rejects.toThrow();
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('rejects minimal and contradictory PASS envelopes via verify-sig with exit 1 (BC-R8-04)', async () => {
    const pair = generateEd25519KeyPair();
    const pubPath = path.join(tmpDir, 'trusted-r8-04.pub');
    await fsp.writeFile(pubPath, pair.publicKeyPem, 'utf8');
    const { signReport } = await import('../../src/crypto.js');

    // Minimal envelope
    const minEnv = signReport(
      {
        status: 'PASS',
        signing: {
          keyMode: 'provided',
          algorithm: 'Ed25519',
          publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
        },
      } as unknown as Parameters<typeof signReport>[0],
      pair.privateKey,
      'provided',
    );
    const minPath = path.join(tmpDir, 'minimal-pass.json');
    await fsp.writeFile(minPath, JSON.stringify(minEnv), 'utf8');
    const capMin = createMemoryIo();
    expect(await runCli(['verify-sig', minPath, '--pubkey', pubPath], capMin.io)).toBe(1);
    expect(capMin.stderr).toContain('Signature INVALID:');

    // Contradictory PASS envelope (networkMode: 'host', restore.success: false, failed assertion)
    const badEnv = signReport(
      {
        tool: { name: 'backupcert', version: '0.1.1' },
        drillId: '11111111-2222-3333-4444-555555555555',
        timestampUtc: '2026-12-29T00:00:00Z',
        label: null,
        status: 'PASS',
        frameworks: ['SOC2-A1.3'],
        backup: {
          fileName: 'a.sql',
          sizeBytes: 10,
          sha256: 'a'.repeat(64),
          detectedFormat: 'plain',
          formatUsed: 'plain',
        },
        environment: {
          pgImage: 'postgres:16-alpine',
          postgresVersion: '16.4',
          networkMode: 'host' as unknown as 'none',
          containerDestroyed: true,
          keepContainer: false,
        },
        timing: {
          bootDurationMs: 1,
          restoreDurationMs: 1,
          verificationDurationMs: 1,
          rtoMs: 3,
          rtoTargetMs: 1,
          rtoWithinTarget: false,
        },
        restore: { success: false, exitCode: 3, errorSummary: 'failed' },
        inventory: { schemaCount: 0, tableCount: 0, totalRows: 0, tables: [] },
        assertions: [
          {
            type: 'rows',
            name: 'users>=1',
            passed: false,
            expected: '>= 1',
            actual: 0,
            detail: 'fail',
          },
        ],
        signing: {
          keyMode: 'ephemeral',
          algorithm: 'Ed25519',
          publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
        },
      },
      pair.privateKey,
      'ephemeral',
    );
    const badPath = path.join(tmpDir, 'contradictory-pass.json');
    await fsp.writeFile(badPath, JSON.stringify(badEnv), 'utf8');
    const capBad = createMemoryIo();
    expect(await runCli(['verify-sig', badPath, '--json'], capBad.io)).toBe(1);
    const badParsed = JSON.parse(capBad.stdout) as { valid: boolean; errors: string[] };
    expect(badParsed.valid).toBe(false);
    expect(badParsed.errors.length).toBeGreaterThanOrEqual(4);

    // Blocking #1: array networkMode with ANSI/C1/BiDi/U+2028 must exit 1 with sanitized JSON stdout
    const arrayNetReport = {
      tool: { name: 'backupcert', version: '0.1.1' },
      drillId: '11111111-2222-3333-4444-555555555555',
      timestampUtc: '2026-12-29T00:00:00Z',
      label: null,
      status: 'PASS' as const,
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'a.sql',
        sizeBytes: 10,
        sha256: 'a'.repeat(64),
        detectedFormat: 'plain' as const,
        formatUsed: 'plain' as const,
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: '16.4',
        networkMode: ['\x1b[31mRED\x9b31m\u202e\u2028SPOOF'] as unknown as 'none',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 1,
        restoreDurationMs: 1,
        verificationDurationMs: 1,
        rtoMs: 3,
        rtoTargetMs: null,
        rtoWithinTarget: null,
      },
      restore: { success: true, exitCode: 0, errorSummary: null },
      inventory: { schemaCount: 0, tableCount: 0, totalRows: 0, tables: [] },
      assertions: [],
      signing: {
        keyMode: 'provided' as const,
        algorithm: 'Ed25519' as const,
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    };
    const arrayNetPath = path.join(tmpDir, 'array-network-mode.json');
    await fsp.writeFile(
      arrayNetPath,
      JSON.stringify(signReport(arrayNetReport, pair.privateKey, 'provided')),
      'utf8',
    );
    const capArrNet = createMemoryIo();
    expect(await runCli(['verify-sig', arrayNetPath, '--pubkey', pubPath, '--json'], capArrNet.io)).toBe(1);
    expect(capArrNet.stdout).not.toMatch(/[\x1b\x9b\u202e\u2028\u2029]/);
    expect(capArrNet.stdout).not.toContain('SPOOF');
    expect(capArrNet.stdout).not.toContain('RED');
    const arrNetParsed = JSON.parse(capArrNet.stdout) as { valid: boolean; errors: string[] };
    expect(arrNetParsed.valid).toBe(false);
    expect(arrNetParsed.errors).toContain(
      'Invalid report.environment.networkMode object (expected "none")',
    );

    // Blocking #2: PASS + exitCode !== 0 (3 or null) and forged inventory summary counts must exit 1
    for (const [label, mutate] of [
      [
        'pass-exit-3',
        (r: typeof arrayNetReport) => {
          r.environment.networkMode = 'none';
          r.restore = { success: true, exitCode: 3, errorSummary: 'ERROR: syntax error' } as unknown as typeof r.restore;
        },
      ],
      [
        'pass-exit-null',
        (r: typeof arrayNetReport) => {
          r.environment.networkMode = 'none';
          r.restore = { success: true, exitCode: null, errorSummary: null } as unknown as typeof r.restore;
        },
      ],
      [
        'forged-inventory',
        (r: typeof arrayNetReport) => {
          r.environment.networkMode = 'none';
          r.inventory = { schemaCount: 0, tableCount: 999, totalRows: 999999, tables: [] };
        },
      ],
    ] as const) {
      const cloned = structuredClone(arrayNetReport);
      mutate(cloned);
      const p = path.join(tmpDir, `${label}.json`);
      await fsp.writeFile(p, JSON.stringify(signReport(cloned, pair.privateKey, 'provided')), 'utf8');
      const cap = createMemoryIo();
      expect(await runCli(['verify-sig', p, '--pubkey', pubPath, '--json'], cap.io), label).toBe(1);
      expect((JSON.parse(cap.stdout) as { valid: boolean }).valid, label).toBe(false);
    }
  });

  it('rejects unauthenticated signature.publicKeyPem dual-key/trailing-DER smuggling in verify-sig --pubkey (BC-R10-01)', async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-cli-r10-01-'));
    try {
      const kp1 = generateEd25519KeyPair();
      const kp2 = generateEd25519KeyPair();
      const pubPath = path.join(tmpDir, 'trusted.pub');
      await fsp.writeFile(pubPath, kp1.publicKeyPem, 'utf8');

      const env = buildAndSignVerificationReport({
        label: 'r10-test',
        frameworks: ['SOC2-A1.3'],
        backup: {
          fileName: 'prod.sql',
          sizeBytes: 512,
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
          verificationDurationMs: 50,
          rtoMs: 750,
          rtoTargetSeconds: 10,
        },
        restore: { success: true, exitCode: 0, errorSummary: null },
        tables: [{ schema: 'public', table: 'users', columnCount: 2, rowCount: 5 }],
        assertions: [],
        signing: {
          privateKey: kp1.privateKey,
          keyMode: 'provided',
          publicKeyFingerprintSha256: kp1.publicKeyFingerprintSha256,
        },
      });

      const spki1 = kp1.publicKey.export({ type: 'spki', format: 'der' });
      const spki2 = kp2.publicKey.export({ type: 'spki', format: 'der' });
      const spki1B64 = spki1.toString('base64');
      const wsPad = ' \t\n'.repeat(1366);

      const smuggledVariants: Array<[string, string]> = [
        [
          'dual-key-trailing-der',
          `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([
            spki1,
            spki2,
            Buffer.from('SMUGGLED'),
          ]).toString('base64')}\n-----END PUBLIC KEY-----\n`,
        ],
        [
          'ws-mixed-eol-60-line-wrap',
          `${wsPad}-----BEGIN PUBLIC KEY-----\r\n${spki1B64.split('').join('\n')}\n-----END PUBLIC KEY-----\r\n${wsPad}`,
        ],
        [
          '30-30-line-wrap',
          `-----BEGIN PUBLIC KEY-----\n${spki1B64.slice(0, 30)}\n${spki1B64.slice(30)}\n-----END PUBLIC KEY-----\n`,
        ],
        [
          'double-trailing-newline',
          `${kp1.publicKeyPem}\n`,
        ],
      ];

      for (const [label, badPubPem] of smuggledVariants) {
        const smuggled = structuredClone(env);
        smuggled.signature.publicKeyPem = badPubPem;
        const repPath = path.join(tmpDir, `${label}.json`);
        await fsp.writeFile(repPath, JSON.stringify(smuggled), 'utf8');

        const cap = createMemoryIo();
        const code = await runCli(['verify-sig', repPath, '--pubkey', pubPath, '--json'], cap.io);
        expect(code, label).toBe(1);
        const parsed = JSON.parse(cap.stdout) as { valid: boolean; errors: string[] };
        expect(parsed.valid, label).toBe(false);
        expect(
          parsed.errors.some((e) => e.includes('canonical') || e.includes('trailing')),
          label,
        ).toBe(true);
      }
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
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
