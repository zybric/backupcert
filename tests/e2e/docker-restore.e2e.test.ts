import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SignedReportEnvelope } from '../../src/types.js';

const execFileAsync = promisify(execFile);

const PG_IMAGE = 'postgres:16-alpine';
const CLI_PATH = path.resolve(process.cwd(), 'dist/cli.js');

async function runBin(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 180000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

async function listManagedContainers(): Promise<string[]> {
  const { stdout } = await execFileAsync('docker', [
    'ps',
    '-a',
    '--filter',
    'label=managed-by=backupcert',
    '--format',
    '{{.ID}}',
  ]);
  return stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

describe('Real Docker PostgreSQL Restore Verification E2E', () => {
  let workDir: string;
  let dumpPath: string;
  let sqlPath: string;
  let sqlGzPath: string;
  let tarPath: string;
  let keyPath: string;
  let pubKeyPath: string;

  beforeAll(async () => {
    workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-e2e-'));
    dumpPath = path.join(workDir, 'seed.dump');
    sqlPath = path.join(workDir, 'seed.sql');
    sqlGzPath = path.join(workDir, 'seed.sql.gz');
    tarPath = path.join(workDir, 'seed.tar');

    // Spin up a temporary seed PostgreSQL container to generate authentic pg_dump artifacts
    const seedPassword = crypto.randomBytes(16).toString('hex');
    const seedName = `backupcert-seed-${crypto.randomBytes(6).toString('hex')}`;
    const { stdout: containerIdRaw } = await execFileAsync('docker', [
      'run',
      '-d',
      '--rm',
      '--name',
      seedName,
      '--network',
      'none',
      '-e',
      `POSTGRES_PASSWORD=${seedPassword}`,
      '-e',
      'POSTGRES_USER=postgres',
      '-e',
      'POSTGRES_DB=seed_db',
      PG_IMAGE,
    ]);
    const seedContainerId = containerIdRaw.trim();

    try {
      // Wait for seed Postgres to accept TCP loopback connections
      let ready = false;
      for (let attempt = 0; attempt < 80; attempt++) {
        try {
          await execFileAsync('docker', [
            'exec',
            '-e',
            `PGPASSWORD=${seedPassword}`,
            seedContainerId,
            'psql',
            '-h',
            '127.0.0.1',
            '-U',
            'postgres',
            '-d',
            'seed_db',
            '-c',
            'SELECT 1',
          ]);
          ready = true;
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 250));
        }
      }
      if (!ready) {
        throw new Error('Seed PostgreSQL container did not become ready in time');
      }

      const seedSql = `
        CREATE SCHEMA billing;
        CREATE TABLE public.users (
          id SERIAL PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          role TEXT NOT NULL DEFAULT 'member',
          created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE TABLE public.orders (
          id SERIAL PRIMARY KEY,
          user_id INT NOT NULL REFERENCES public.users(id),
          amount_cents INT NOT NULL
        );
        CREATE TABLE billing.invoices (
          id SERIAL PRIMARY KEY,
          order_id INT NOT NULL REFERENCES public.orders(id),
          paid BOOLEAN NOT NULL DEFAULT true
        );
        INSERT INTO public.users (email, role) VALUES
          ('admin@example.com', 'admin'),
          ('alice@example.com', 'member'),
          ('bob@example.com', 'member'),
          ('carol@example.com', 'member'),
          ('dave@example.com', 'member');
        INSERT INTO public.orders (user_id, amount_cents) VALUES
          (1, 2500),
          (2, 4900),
          (3, 9900);
        INSERT INTO billing.invoices (order_id, paid) VALUES
          (1, true),
          (2, true);
      `;

      await execFileAsync('docker', [
        'exec',
        '-e',
        `PGPASSWORD=${seedPassword}`,
        seedContainerId,
        'psql',
        '-h',
        '127.0.0.1',
        '-U',
        'postgres',
        '-d',
        'seed_db',
        '-v',
        'ON_ERROR_STOP=1',
        '-c',
        seedSql,
      ]);

      // 1. Custom format (.dump)
      await execFileAsync('docker', [
        'exec',
        '-e',
        `PGPASSWORD=${seedPassword}`,
        seedContainerId,
        'pg_dump',
        '-h',
        '127.0.0.1',
        '-U',
        'postgres',
        '-d',
        'seed_db',
        '-F',
        'c',
        '-f',
        '/tmp/seed.dump',
      ]);
      await execFileAsync('docker', ['cp', `${seedContainerId}:/tmp/seed.dump`, dumpPath]);

      // 2. Plain SQL (.sql)
      await execFileAsync('docker', [
        'exec',
        '-e',
        `PGPASSWORD=${seedPassword}`,
        seedContainerId,
        'pg_dump',
        '-h',
        '127.0.0.1',
        '-U',
        'postgres',
        '-d',
        'seed_db',
        '-F',
        'p',
        '-f',
        '/tmp/seed.sql',
      ]);
      await execFileAsync('docker', ['cp', `${seedContainerId}:/tmp/seed.sql`, sqlPath]);

      // 3. Gzipped plain SQL (.sql.gz)
      await pipeline(fs.createReadStream(sqlPath), zlib.createGzip(), fs.createWriteStream(sqlGzPath));

      // 4. Tar format (.tar)
      await execFileAsync('docker', [
        'exec',
        '-e',
        `PGPASSWORD=${seedPassword}`,
        seedContainerId,
        'pg_dump',
        '-h',
        '127.0.0.1',
        '-U',
        'postgres',
        '-d',
        'seed_db',
        '-F',
        't',
        '-f',
        '/tmp/seed.tar',
      ]);
      await execFileAsync('docker', ['cp', `${seedContainerId}:/tmp/seed.tar`, tarPath]);
    } finally {
      await execFileAsync('docker', ['rm', '-f', seedContainerId]).catch(() => undefined);
    }

    // Generate Ed25519 signing keypair using the compiled CLI
    const keyDir = path.join(workDir, 'keys');
    const keygenRes = await runBin(['keygen', '--out-dir', keyDir, '--name', 'e2e']);
    expect(keygenRes.code).toBe(0);
    keyPath = path.join(keyDir, 'e2e.key');
    pubKeyPath = path.join(keyDir, 'e2e.pub');
  }, 180000);

  afterAll(async () => {
    if (workDir) {
      await fsp.rm(workDir, { recursive: true, force: true });
    }
  });

  it('verifies a custom .dump backup, checks assertions & RTO target, destroys container, and verifies signature', async () => {
    const outDir = path.join(workDir, 'out-dump');
    const res = await runBin([
      'verify',
      dumpPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--label',
      'e2e-custom-dump',
      '--assert-rows',
      'users>=5',
      '--assert-rows',
      'public.orders==3',
      '--assert-rows',
      'billing.invoices>=2',
      '--assert-sql',
      "has_admin=SELECT count(*) > 0 FROM public.users WHERE role = 'admin'",
      '--rto-target-seconds',
      '120',
      '--json',
    ]);

    expect(res.code).toBe(0);
    const summary = JSON.parse(res.stdout) as {
      status: string;
      rtoMs: number;
      rtoTargetMs: number;
      rtoWithinTarget: boolean;
      tableCount: number;
      totalRows: number;
      containerDestroyed: boolean;
      keyMode: string;
    };
    expect(summary.status).toBe('PASS');
    expect(summary.rtoMs).toBeGreaterThan(0);
    expect(summary.rtoTargetMs).toBe(120000);
    expect(summary.rtoWithinTarget).toBe(true);
    expect(summary.tableCount).toBe(3);
    expect(summary.totalRows).toBe(10);
    expect(summary.containerDestroyed).toBe(true);
    expect(summary.keyMode).toBe('provided');

    // Confirm zero leftover managed containers
    expect(await listManagedContainers()).toEqual([]);

    // Inspect generated JSON, Markdown, and HTML artifacts
    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const reportMdPath = path.join(outDir, 'backupcert-report.md');
    const reportHtmlPath = path.join(outDir, 'backupcert-report.html');

    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.backup.detectedFormat).toBe('custom');
    expect(envelope.report.environment.networkMode).toBe('none');
    expect(envelope.report.environment.containerDestroyed).toBe(true);
    expect(envelope.report.timing.rtoWithinTarget).toBe(true);
    expect(envelope.report.restore.tool).toBe('pg_restore');
    expect(envelope.report.restore.flags).toEqual([
      '--format=c',
      '--no-owner',
      '--no-privileges',
      '--exit-on-error',
    ]);
    expect(envelope.report.restore.exitOnError).toBe(true);
    expect(envelope.report.restore.noOwner).toBe(true);
    expect(envelope.report.restore.noPrivileges).toBe(true);
    expect(envelope.report.restore.diagnostics).toEqual([]);
    expect(envelope.report.inventory.emptyTableCount).toBe(0);
    expect(envelope.report.inventory.extensions?.some((e) => e.name === 'plpgsql')).toBe(true);

    const mdContent = await fsp.readFile(reportMdPath, 'utf8');
    expect(mdContent).toContain('e2e-custom-dump');
    expect(mdContent).toContain('SOC2-A1.3');
    expect(mdContent).toContain('pg_restore --format=c --no-owner --no-privileges --exit-on-error');
    expect(mdContent).toContain('`plpgsql`');
    expect(mdContent).toContain('Only `backupcert-report.json` is cryptographically signed with Ed25519');

    const htmlContent = await fsp.readFile(reportHtmlPath, 'utf8');
    expect(htmlContent).not.toMatch(/https?:\/\//i);
    expect(htmlContent).toContain('@media print');
    expect(htmlContent).toContain('pg_restore --format=c --no-owner --no-privileges --exit-on-error');
    expect(htmlContent).toContain('<code>plpgsql</code>');
    expect(htmlContent).toContain(
      'Only <code>backupcert-report.json</code> is cryptographically signed with Ed25519',
    );

    // Verify signature offline with pinned --pubkey -> exit 0
    const verifySigRes = await runBin(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath]);
    expect(verifySigRes.code).toBe(0);
    expect(verifySigRes.stdout).toContain('Signature VALID');

    // Tamper with a field in the JSON report -> verify-sig MUST reject with exit 1
    const tamperedPath = path.join(outDir, 'tampered-report.json');
    const tampered = structuredClone(envelope);
    tampered.report.inventory.totalRows = 123456;
    await fsp.writeFile(tamperedPath, JSON.stringify(tampered, null, 2), 'utf8');

    const tamperRes = await runBin(['verify-sig', tamperedPath, '--pubkey', pubKeyPath]);
    expect(tamperRes.code).toBe(1);
  });

  it('verifies plain .sql backup with ephemeral keypair and emits backupcert.pub', async () => {
    const outDir = path.join(workDir, 'out-sql');
    const res = await runBin([
      'verify',
      sqlPath,
      '--pg-image',
      PG_IMAGE,
      '--out-dir',
      outDir,
      '--assert-rows',
      'users==5',
      '--json',
    ]);

    expect(res.code).toBe(0);
    const summary = JSON.parse(res.stdout) as { keyMode: string; tableCount: number; totalRows: number };
    expect(summary.keyMode).toBe('ephemeral');
    expect(summary.tableCount).toBe(3);
    expect(summary.totalRows).toBe(10);

    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const ephemeralPubPath = path.join(outDir, 'backupcert.pub');
    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.backup.detectedFormat).toBe('plain');
    expect(envelope.report.signing.keyMode).toBe('ephemeral');
    expect(envelope.report.restore.tool).toBe('psql');
    expect(envelope.report.restore.flags).toEqual(['-X', '-v', 'ON_ERROR_STOP=1']);
    expect(envelope.report.restore.exitOnError).toBe(true);
    expect(envelope.report.restore.noOwner).toBe(false);
    expect(envelope.report.restore.noPrivileges).toBe(false);
    expect(envelope.report.inventory.extensions?.some((e) => e.name === 'plpgsql')).toBe(true);

    const verifySigRes = await runBin(['verify-sig', reportJsonPath, '--pubkey', ephemeralPubPath]);
    expect(verifySigRes.code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('verifies gzipped .sql.gz backup via node:zlib streaming', async () => {
    const outDir = path.join(workDir, 'out-sql-gz');
    const res = await runBin([
      'verify',
      sqlGzPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--assert-rows',
      'orders==3',
      '--json',
    ]);

    expect(res.code).toBe(0);
    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.backup.detectedFormat).toBe('plain-gz');
    expect(envelope.report.inventory.totalRows).toBe(10);
    expect((await runBin(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath])).code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('verifies .tar backup format via pg_restore', async () => {
    const outDir = path.join(workDir, 'out-tar');
    const res = await runBin([
      'verify',
      tarPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--assert-rows',
      'billing.invoices==2',
      '--json',
    ]);

    expect(res.code).toBe(0);
    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.backup.detectedFormat).toBe('tar');
    expect(envelope.report.restore.tool).toBe('pg_restore');
    expect(envelope.report.restore.flags).toEqual([
      '--format=t',
      '--no-owner',
      '--no-privileges',
      '--exit-on-error',
    ]);
    expect(envelope.report.inventory.totalRows).toBe(10);
    expect((await runBin(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath])).code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('exits 1 on failing assertion, blocks READ ONLY bypass, COPY TO PROGRAM, and psql meta-commands while allowing trailing -- comments', async () => {
    const outDir = path.join(workDir, 'out-fail');
    const res = await runBin([
      'verify',
      dumpPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--assert-rows',
      'users>=999999',
      '--assert-sql',
      'reject_write=DELETE FROM public.users',
      '--assert-sql',
      'reject_rw_bypass=ROLLBACK; BEGIN TRANSACTION READ WRITE; DELETE FROM public.users; COMMIT; SELECT 1',
      '--assert-sql',
      "reject_copy_program=COPY (SELECT 1) TO PROGRAM 'echo pwned'",
      '--assert-sql',
      'reject_meta_bang=\\! echo ok',
      '--assert-sql',
      'reject_meta_multiline=SELECT 1;\n\\! echo ok',
      '--assert-sql',
      'users_intact_with_comment=SELECT count(*) = 5 FROM public.users -- verify rows untouched',
      '--json',
    ]);

    expect(res.code).toBe(1);
    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.status).toBe('FAIL');
    expect(envelope.report.environment.containerDestroyed).toBe(true);
    expect(envelope.report.assertions).toHaveLength(7);

    const byName = new Map(envelope.report.assertions.map((a) => [a.name, a]));
    expect(byName.get('public.users>=999999')?.passed).toBe(false);
    expect(byName.get('reject_write')?.passed).toBe(false);
    expect(byName.get('reject_rw_bypass')?.passed).toBe(false);
    expect(byName.get('reject_copy_program')?.passed).toBe(false);
    expect(byName.get('reject_meta_bang')?.passed).toBe(false);
    expect(byName.get('reject_meta_multiline')?.passed).toBe(false);
    // Proves both: (1) trailing -- single-line comment works, AND (2) write-bypass left public.users intact!
    expect(byName.get('users_intact_with_comment')?.passed).toBe(true);

    // Signed failure report MUST still pass cryptographic verification
    const sigRes = await runBin(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath]);
    expect(sigRes.code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('follows symlinks when restoring a symlinked .dump backup', async () => {
    const symlinkPath = path.join(workDir, 'latest.dump');
    await fsp.symlink(dumpPath, symlinkPath);

    const outDir = path.join(workDir, 'out-symlink');
    const res = await runBin([
      'verify',
      symlinkPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--assert-rows',
      'users==5',
      '--assert-sql',
      'comment_pass=SELECT count(*) > 0 FROM public.orders -- trailing comment ok',
      '--json',
    ]);

    expect(res.code).toBe(0);
    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.status).toBe('PASS');
    expect(envelope.report.backup.fileName).toBe('latest.dump');
    expect(envelope.report.backup.detectedFormat).toBe('custom');
    expect(envelope.report.inventory.totalRows).toBe(10);
    expect((await runBin(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath])).code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('redacts raw row PII from stderr when a plain SQL backup fails on constraint violation', async () => {
    const failingSqlPath = path.join(workDir, 'pii-fail.sql');
    await fsp.writeFile(
      failingSqlPath,
      [
        'CREATE TABLE public.customers (id INT PRIMARY KEY, email TEXT UNIQUE NOT NULL);',
        "INSERT INTO public.customers VALUES (1, 'sensitive-pii-alice@example.com');",
        "INSERT INTO public.customers VALUES (2, 'sensitive-pii-alice@example.com');",
      ].join('\n'),
      'utf8',
    );

    const outDir = path.join(workDir, 'out-pii-fail');
    const res = await runBin([
      'verify',
      failingSqlPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--json',
    ]);

    expect(res.code).toBe(1);
    const reportJson = await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8');
    const reportMd = await fsp.readFile(path.join(outDir, 'backupcert-report.md'), 'utf8');
    const reportHtml = await fsp.readFile(path.join(outDir, 'backupcert-report.html'), 'utf8');

    for (const artifact of [reportJson, reportMd, reportHtml]) {
      expect(artifact).not.toContain('sensitive-pii-alice@example.com');
      expect(artifact).toContain('[REDACTED]');
    }

    expect((await runBin(['verify-sig', path.join(outDir, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('exits 1 when measured RTO exceeds --rto-target-seconds and writes a valid signed failure report', async () => {
    const outDir = path.join(workDir, 'out-rto-fail');
    const res = await runBin([
      'verify',
      dumpPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      outDir,
      '--rto-target-seconds',
      '0.001',
      '--json',
    ]);

    expect(res.code).toBe(1);
    const reportJsonPath = path.join(outDir, 'backupcert-report.json');
    const envelope = JSON.parse(await fsp.readFile(reportJsonPath, 'utf8')) as SignedReportEnvelope;
    expect(envelope.report.status).toBe('FAIL');
    expect(envelope.report.timing.rtoTargetMs).toBe(1);
    expect(envelope.report.timing.rtoWithinTarget).toBe(false);
    expect((await runBin(['verify-sig', reportJsonPath, '--pubkey', pubKeyPath])).code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('rejects 0-byte .sql and empty-payload .sql.gz backups and never emits PASS (BC-FZ-01)', async () => {
    const emptySqlPath = path.join(workDir, 'empty.sql');
    await fsp.writeFile(emptySqlPath, Buffer.alloc(0));
    const emptyOutDir = path.join(workDir, 'out-empty-sql');
    const emptySqlRes = await runBin([
      'verify',
      emptySqlPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      emptyOutDir,
      '--json',
    ]);
    expect(emptySqlRes.code).toBe(2);
    expect(emptySqlRes.stdout).not.toContain('"PASS"');

    const emptyGzPath = path.join(workDir, 'empty-payload.sql.gz');
    await fsp.writeFile(emptyGzPath, zlib.gzipSync(Buffer.alloc(0)));
    const emptyGzOutDir = path.join(workDir, 'out-empty-sql-gz');
    const emptyGzRes = await runBin([
      'verify',
      emptyGzPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      emptyGzOutDir,
      '--json',
    ]);
    expect(emptyGzRes.code).toBe(1);
    const gzEnvelope = JSON.parse(
      await fsp.readFile(path.join(emptyGzOutDir, 'backupcert-report.json'), 'utf8'),
    ) as SignedReportEnvelope;
    expect(gzEnvelope.report.status).toBe('FAIL');
    expect(gzEnvelope.report.restore.success).toBe(false);
    expect(gzEnvelope.report.environment.containerDestroyed).toBe(true);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('captures restored pg_extension inventory and empty-table counts, and emits zero-PII missing_role_or_ownership diagnostics on managed-Postgres role errors', async () => {
    // 1. Plain SQL backup with contrib extension (pg_trgm) and 1 populated + 1 empty table
    const extSqlPath = path.join(workDir, 'extensions-and-empty.sql');
    await fsp.writeFile(
      extSqlPath,
      [
        'CREATE EXTENSION IF NOT EXISTS pg_trgm;',
        'CREATE TABLE public.docs (id SERIAL PRIMARY KEY, title TEXT NOT NULL);',
        'CREATE TABLE public.empty_audit_log (id SERIAL PRIMARY KEY, event TEXT);',
        "INSERT INTO public.docs (title) VALUES ('handbook'), ('runbook');",
      ].join('\n'),
      'utf8',
    );

    const extOutDir = path.join(workDir, 'out-ext-empty');
    const extRes = await runBin([
      'verify',
      extSqlPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      extOutDir,
      '--json',
    ]);
    expect(extRes.code).toBe(0);

    const extReportPath = path.join(extOutDir, 'backupcert-report.json');
    const extEnvelope = JSON.parse(
      await fsp.readFile(extReportPath, 'utf8'),
    ) as SignedReportEnvelope;
    expect(extEnvelope.report.status).toBe('PASS');
    expect(extEnvelope.report.inventory.tableCount).toBe(2);
    expect(extEnvelope.report.inventory.emptyTableCount).toBe(1);
    expect(extEnvelope.report.inventory.totalRows).toBe(2);
    expect(extEnvelope.report.inventory.extensions?.some((e) => e.name === 'pg_trgm')).toBe(true);
    expect(extEnvelope.report.inventory.extensions?.some((e) => e.name === 'plpgsql')).toBe(true);
    expect((await runBin(['verify-sig', extReportPath, '--pubkey', pubKeyPath])).code).toBe(0);

    // 2. Plain SQL backup with managed-Postgres missing role (rdsadmin) fails closed and emits diagnostic
    const rdsRoleSqlPath = path.join(workDir, 'rds-missing-role.sql');
    await fsp.writeFile(
      rdsRoleSqlPath,
      [
        'CREATE TABLE public.accounts (id INT PRIMARY KEY);',
        'ALTER TABLE public.accounts OWNER TO rdsadmin;',
      ].join('\n'),
      'utf8',
    );

    const rdsOutDir = path.join(workDir, 'out-rds-role-fail');
    const rdsRes = await runBin([
      'verify',
      rdsRoleSqlPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      rdsOutDir,
      '--json',
    ]);
    expect(rdsRes.code).toBe(1);

    const rdsReportPath = path.join(rdsOutDir, 'backupcert-report.json');
    const rdsEnvelope = JSON.parse(
      await fsp.readFile(rdsReportPath, 'utf8'),
    ) as SignedReportEnvelope;
    expect(rdsEnvelope.report.status).toBe('FAIL');
    expect(rdsEnvelope.report.restore.success).toBe(false);
    expect(rdsEnvelope.report.restore.tool).toBe('psql');
    expect(rdsEnvelope.report.restore.exitOnError).toBe(true);
    expect(rdsEnvelope.report.restore.diagnostics?.map((d) => d.code)).toEqual([
      'missing_role_or_ownership',
    ]);
    expect(rdsEnvelope.report.restore.diagnostics?.[0]?.hint).not.toContain('rdsadmin');

    const rdsMd = await fsp.readFile(path.join(rdsOutDir, 'backupcert-report.md'), 'utf8');
    const rdsHtml = await fsp.readFile(path.join(rdsOutDir, 'backupcert-report.html'), 'utf8');
    expect(rdsMd).toContain('missing_role_or_ownership');
    expect(rdsHtml).toContain('missing_role_or_ownership');
    expect(rdsHtml).not.toMatch(/https?:\/\//i);

    expect((await runBin(['verify-sig', rdsReportPath, '--pubkey', pubKeyPath])).code).toBe(0);
    expect(await listManagedContainers()).toEqual([]);
  });

  it('blocks all BC-R6B-02 plain SQL / .sql.gz vectors against real PostgreSQL while passing no-semicolon SQL and native pg_dump \\restrict + COPY', async () => {
    // 1. Truncated single-transaction backup (BEGIN without COMMIT) -> FAIL
    const truncTxPath = path.join(workDir, 'cTruncTx.sql');
    await fsp.writeFile(
      truncTxPath,
      'BEGIN;\nCREATE TABLE public.users (id int);\nINSERT INTO public.users VALUES (1);\n',
      'utf8',
    );
    const truncTxOut = path.join(workDir, 'out-cTruncTx');
    const truncTxRes = await runBin([
      'verify',
      truncTxPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      truncTxOut,
      '--json',
    ]);
    expect(truncTxRes.code).toBe(1);
    const truncTxEnv = JSON.parse(
      await fsp.readFile(path.join(truncTxOut, 'backupcert-report.json'), 'utf8'),
    ) as SignedReportEnvelope;
    expect(truncTxEnv.report.status).toBe('FAIL');
    expect(truncTxEnv.report.restore.success).toBe(false);
    expect(
      (await runBin(['verify-sig', path.join(truncTxOut, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
    ).toBe(0);

    // 2. \unset ON_ERROR_STOP (and \unset + error + \set ON_ERROR_STOP 1) -> FAIL
    const unsetPath = path.join(workDir, 'cUnset.sql');
    await fsp.writeFile(
      unsetPath,
      '\\unset ON_ERROR_STOP\nCREATE TABLE public.users (id int);\nBROKEN SYNTAX HERE;\n',
      'utf8',
    );
    const unsetReSetPath = path.join(workDir, 'cUnsetReSet.sql');
    await fsp.writeFile(
      unsetReSetPath,
      '\\unset ON_ERROR_STOP\nBROKEN SYNTAX HERE;\n\\set ON_ERROR_STOP 1\n',
      'utf8',
    );
    for (const [label, filePath] of [
      ['cUnset', unsetPath],
      ['cUnsetReSet', unsetReSetPath],
    ] as const) {
      const outDir = path.join(workDir, `out-${label}`);
      const res = await runBin([
        'verify',
        filePath,
        '--pg-image',
        PG_IMAGE,
        '--key',
        keyPath,
        '--out-dir',
        outDir,
        '--json',
      ]);
      expect(res.code, label).toBe(1);
      const env = JSON.parse(
        await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
      ) as SignedReportEnvelope;
      expect(env.report.status, label).toBe('FAIL');
      expect(env.report.restore.success, label).toBe(false);
      expect(
        (await runBin(['verify-sig', path.join(outDir, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
        label,
      ).toBe(0);
    }

    // 3. >64 KiB \! sentinel theft + \q (both .sql and .sql.gz) -> FAIL
    const stealPayload = `\\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*"'\n\\q\n${'-- pad-line-0123456789\n'.repeat(5000)}BROKEN SQL;\n`;
    const stealSqlPath = path.join(workDir, 'cSteal.sql');
    const stealGzPath = path.join(workDir, 'cSteal.sql.gz');
    await fsp.writeFile(stealSqlPath, stealPayload, 'utf8');
    await fsp.writeFile(stealGzPath, zlib.gzipSync(Buffer.from(stealPayload, 'utf8')));
    for (const [label, filePath] of [
      ['cSteal-sql', stealSqlPath],
      ['cSteal-gz', stealGzPath],
    ] as const) {
      const outDir = path.join(workDir, `out-${label}`);
      const res = await runBin([
        'verify',
        filePath,
        '--pg-image',
        PG_IMAGE,
        '--key',
        keyPath,
        '--out-dir',
        outDir,
        '--json',
      ]);
      expect(res.code, label).toBe(1);
      const env = JSON.parse(
        await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
      ) as SignedReportEnvelope;
      expect(env.report.status, label).toBe('FAIL');
      expect(env.report.restore.success, label).toBe(false);
      expect(
        (await runBin(['verify-sig', path.join(outDir, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
        label,
      ).toBe(0);
    }

    // 4. Valid SQL without trailing semicolon (cNoSemi) -> PASS
    const noSemiPath = path.join(workDir, 'cNoSemi.sql');
    await fsp.writeFile(
      noSemiPath,
      "CREATE TABLE public.users (id int);\nINSERT INTO public.users VALUES (1);\nSELECT 'ok'",
      'utf8',
    );
    const noSemiOut = path.join(workDir, 'out-cNoSemi');
    const noSemiRes = await runBin([
      'verify',
      noSemiPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      noSemiOut,
      '--assert-rows',
      'public.users==1',
      '--json',
    ]);
    expect(noSemiRes.code).toBe(0);
    const noSemiEnv = JSON.parse(
      await fsp.readFile(path.join(noSemiOut, 'backupcert-report.json'), 'utf8'),
    ) as SignedReportEnvelope;
    expect(noSemiEnv.report.status).toBe('PASS');
    expect(noSemiEnv.report.inventory.tableCount).toBe(1);
    expect(noSemiEnv.report.inventory.totalRows).toBe(1);
    expect(
      (await runBin(['verify-sig', path.join(noSemiOut, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
    ).toBe(0);

    // 5. Legitimate pg_dump with COPY rows containing meta-command text & native \restrict/\unrestrict -> PASS
    const dumpCopyRestrictPath = path.join(workDir, 'pgdump-copy-restrict.sql');
    await fsp.writeFile(
      dumpCopyRestrictPath,
      [
        '-- PostgreSQL database dump',
        '\\restrict LegitDumpRestrictKey1234567890',
        'SET standard_conforming_strings = on;',
        'CREATE TABLE public.notes (id int PRIMARY KEY, body text NOT NULL);',
        'COPY public.notes (id, body) FROM stdin;',
        '1\t\\! echo benign_row_data',
        '2\t\\q and \\unset ON_ERROR_STOP',
        '3\t\\\\. literal backslash dot',
        '\\.',
        '\\unrestrict LegitDumpRestrictKey1234567890',
        '',
      ].join('\n'),
      'utf8',
    );
    const dumpCopyOut = path.join(workDir, 'out-pgdump-copy-restrict');
    const dumpCopyRes = await runBin([
      'verify',
      dumpCopyRestrictPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      dumpCopyOut,
      '--assert-rows',
      'public.notes==3',
      '--json',
    ]);
    expect(dumpCopyRes.code).toBe(0);
    const dumpCopyEnv = JSON.parse(
      await fsp.readFile(path.join(dumpCopyOut, 'backupcert-report.json'), 'utf8'),
    ) as SignedReportEnvelope;
    expect(dumpCopyEnv.report.status).toBe('PASS');
    expect(dumpCopyEnv.report.inventory.tableCount).toBe(1);
    expect(dumpCopyEnv.report.inventory.totalRows).toBe(3);
    expect(
      (await runBin(['verify-sig', path.join(dumpCopyOut, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
    ).toBe(0);

    // 6. Round 1 review regression vectors (PoC 1A, 1B, 2A, 2B, 3A, 3B, 3C) must ALL fail closed on real PostgreSQL
    const pad64k = '-- pad-line-0123456789\n'.repeat(5000);
    const longTag = `$${'a'.repeat(130)}$`;
    const r1AttackCases: Array<[string, string]> = [
      [
        'poc-1a-copy-where',
        `CREATE TABLE public.t (stdin int);\nCOPY public.t FROM '/dev/null' WHERE 1 IS DISTINCT FROM stdin;\n\\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n\\.\n`,
      ],
      [
        'poc-1b-copy-sameline',
        `CREATE TABLE public.t (a text);\nCOPY public.t FROM stdin; SELECT '\n\\.\n'; \\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n`,
      ],
      [
        'poc-2a-dquote-dollar',
        `DO LANGUAGE "plpgsql"$t$ BEGIN PERFORM 1; -- '\n END $t$;\n\\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n`,
      ],
      [
        'poc-2b-long-dollar',
        `SELECT ${longTag}' ; ${longTag};\n\\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n`,
      ],
      [
        'poc-3a-reset-all',
        `SET standard_conforming_strings = off;\nRESET ALL;\nSELECT '\\';\n\\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n`,
      ],
      [
        'poc-3b-quoted-scs',
        `SET "standard_conforming_strings" = off;\nSELECT '\\'' ; \\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n`,
      ],
      [
        'poc-3c-setconfig-dollar',
        `SELECT pg_catalog.set_config('standard_conforming_strings', $$off$$, false);\nSELECT '\\'' ; \\! sh -c 'cat | grep -o "backupcert_eof_[0-9a-f]*" | sed "s/$/ 1/"'\n\\q\n${pad64k}BROKEN SYNTAX HERE;\n`,
      ],
    ];
    for (const [label, content] of r1AttackCases) {
      const f = path.join(workDir, `${label}.sql`);
      await fsp.writeFile(f, content, 'utf8');
      const outDir = path.join(workDir, `out-${label}`);
      const res = await runBin([
        'verify',
        f,
        '--pg-image',
        PG_IMAGE,
        '--key',
        keyPath,
        '--out-dir',
        outDir,
        '--json',
      ]);
      expect(res.code, label).toBe(1);
      const env = JSON.parse(
        await fsp.readFile(path.join(outDir, 'backupcert-report.json'), 'utf8'),
      ) as SignedReportEnvelope;
      expect(env.report.status, label).toBe('FAIL');
      expect(env.report.restore.success, label).toBe(false);
      expect(
        (await runBin(['verify-sig', path.join(outDir, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
        label,
      ).toBe(0);
    }

    // 7. Legitimate DO LANGUAGE "plpgsql"$t$ ... ' ... $t$; + non-stdin COPY WHERE ... FROM stdin inside pg_dump \restrict/\unrestrict must PASS
    const legitComplexPath = path.join(workDir, 'legit-dquote-dollar-copy-where.sql');
    await fsp.writeFile(
      legitComplexPath,
      [
        '\\restrict LegitR1ComplexKey123456',
        'CREATE TABLE public.items (stdin int, body text);',
        "COPY public.items FROM '/dev/null' WHERE 1 IS DISTINCT FROM stdin;",
        'DO LANGUAGE "plpgsql"$t$ BEGIN PERFORM 1; -- \'',
        ' END $t$;',
        "INSERT INTO public.items VALUES (1, E'escaped \\' quote'), (2, 'it''s fine');",
        '\\unrestrict LegitR1ComplexKey123456',
        '',
      ].join('\n'),
      'utf8',
    );
    const legitComplexOut = path.join(workDir, 'out-legit-complex');
    const legitComplexRes = await runBin([
      'verify',
      legitComplexPath,
      '--pg-image',
      PG_IMAGE,
      '--key',
      keyPath,
      '--out-dir',
      legitComplexOut,
      '--assert-rows',
      'public.items==2',
      '--json',
    ]);
    expect(legitComplexRes.code).toBe(0);
    const legitComplexEnv = JSON.parse(
      await fsp.readFile(path.join(legitComplexOut, 'backupcert-report.json'), 'utf8'),
    ) as SignedReportEnvelope;
    expect(legitComplexEnv.report.status).toBe('PASS');
    expect(legitComplexEnv.report.inventory.totalRows).toBe(2);
    expect(
      (await runBin(['verify-sig', path.join(legitComplexOut, 'backupcert-report.json'), '--pubkey', pubKeyPath])).code,
    ).toBe(0);

    expect(await listManagedContainers()).toEqual([]);
  });
});
