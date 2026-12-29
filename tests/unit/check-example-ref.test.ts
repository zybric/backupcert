import { execFileSync } from 'node:child_process';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  checkExampleRef,
  DEFAULT_EXAMPLE_REL_PATH,
  parseBackupCertRef,
  validatePinnedSha,
} from '../../scripts/check-example-ref.mjs';

const SCRIPT_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../scripts/check-example-ref.mjs',
);

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

async function initTempRepo(): Promise<string> {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'backupcert-ref-guard-'));
  git(dir, ['init', '-b', 'main']);
  git(dir, ['config', 'user.name', 'Test User']);
  git(dir, ['config', 'user.email', 'test@backupcert.com']);
  return dir;
}

async function writeAndCommit(
  repoDir: string,
  files: Record<string, string>,
  message: string,
): Promise<string> {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(repoDir, relPath);
    await fsp.mkdir(path.dirname(abs), { recursive: true });
    await fsp.writeFile(abs, content, 'utf8');
  }
  git(repoDir, ['add', '.']);
  git(repoDir, ['commit', '-m', message]);
  return git(repoDir, ['rev-parse', 'HEAD']);
}

function makeWorkflowYaml(refLine: string): string {
  return [
    'name: Weekly Drill',
    'jobs:',
    '  drill:',
    '    env:',
    `      BACKUPCERT_REF: ${refLine}`,
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
}

describe('check-example-ref (BC-R4S-01 CI drift guard)', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  it('parses BACKUPCERT_REF with optional comments/quotes and rejects missing or duplicate definitions', () => {
    const sha = 'a'.repeat(40);
    expect(parseBackupCertRef(makeWorkflowYaml(sha))).toBe(sha);
    expect(parseBackupCertRef(makeWorkflowYaml(`${sha} # v0.1.1`))).toBe(sha);
    expect(parseBackupCertRef(makeWorkflowYaml(`"${sha}" # v0.1.1`))).toBe(sha);
    expect(parseBackupCertRef(makeWorkflowYaml(`'${sha}'`))).toBe(sha);

    expect(() => parseBackupCertRef('name: No ref here\n')).toThrow(/not found/);
    expect(() =>
      parseBackupCertRef(`env:\n  BACKUPCERT_REF: ${sha}\n  BACKUPCERT_REF: ${sha}\n`),
    ).toThrow(/Expected exactly one/);
  });

  it('enforces full 40-char lowercase hex commit SHA format', () => {
    expect(validatePinnedSha('c64e0b0363156e037a8b12d881a306ba4b14ac13').valid).toBe(true);
    for (const invalid of [
      '',
      'main',
      'v0.1.1',
      'c64e0b03',
      'C64E0B0363156E037A8B12D881A306BA4B14AC13',
      'g'.repeat(40),
    ]) {
      expect(validatePinnedSha(invalid).valid, invalid).toBe(false);
    }
  });

  it('passes for fresh pin equal to or descending from latest runtime commit, and rejects stale or non-SHA pins', async () => {
    const repoDir = await initTempRepo();
    tempDirs.push(repoDir);

    // 1. Initial runtime commit
    const runtime1 = await writeAndCommit(
      repoDir,
      {
        'src/cli.ts': 'export const v = 1;\n',
        'package.json': '{"name":"backupcert","version":"0.1.0"}\n',
        [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml('main'),
      },
      'initial runtime commit',
    );

    // Invalid mutable branch ref -> fails
    const branchRes = checkExampleRef({ repoDir });
    expect(branchRes.ok).toBe(false);
    expect(branchRes.errors[0]).toContain('40-character lowercase hex commit SHA');

    // Unknown 40-char SHA not in git -> fails
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml('f'.repeat(40)) },
      'pin unknown sha',
    );
    const missingShaRes = checkExampleRef({ repoDir });
    expect(missingShaRes.ok).toBe(false);
    expect(missingShaRes.errors[0]).toContain('does not exist in git history');

    // Pin equal to runtime1 (with trailing `# v0.1.0` comment) -> passes
    const pinnedEqualCommit = await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(`${runtime1} # v0.1.0`) },
      'pin to runtime1',
    );
    const equalRes = checkExampleRef({ repoDir });
    expect(equalRes.ok).toBe(true);
    expect(equalRes.pinnedRef).toBe(runtime1);
    expect(equalRes.latestRuntimeSha).toBe(runtime1);

    // Pin descendant of runtime1 (non-runtime commit after runtime1) -> passes
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(pinnedEqualCommit) },
      'pin to descendant commit',
    );
    const descendantRes = checkExampleRef({ repoDir });
    expect(descendantRes.ok).toBe(true);
    expect(descendantRes.pinnedRef).toBe(pinnedEqualCommit);

    // New runtime commit without updating pin -> stale, fails!
    const runtime2 = await writeAndCommit(
      repoDir,
      { 'src/cli.ts': 'export const v = 2;\n' },
      'security fix in src/cli.ts',
    );
    const staleRes = checkExampleRef({ repoDir });
    expect(staleRes.ok).toBe(false);
    expect(staleRes.latestRuntimeSha).toBe(runtime2);
    expect(staleRes.errors[0]).toContain('Stale BACKUPCERT_REF');
    expect(staleRes.errors[0]).toContain(runtime2);

    // CLI script exits 1 on stale pin
    let cliFailed = false;
    try {
      execFileSync(process.execPath, [SCRIPT_PATH], {
        cwd: repoDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      cliFailed = true;
      expect((err as { status?: number }).status).toBe(1);
    }
    expect(cliFailed).toBe(true);

    // Update pin to runtime2 -> passes both programmatically and via CLI
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(`${runtime2} # v0.1.1`) },
      'bump BACKUPCERT_REF to runtime2',
    );
    expect(checkExampleRef({ repoDir }).ok).toBe(true);
    const cliOut = execFileSync(process.execPath, [SCRIPT_PATH], {
      cwd: repoDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(cliOut).toContain(`BACKUPCERT_REF=${runtime2}`);
  });

  it('supports PR --base / GITHUB_BASE_REF mode to avoid SHA cycle while still catching main drift', async () => {
    const repoDir = await initTempRepo();
    tempDirs.push(repoDir);

    const baseRuntime1 = await writeAndCommit(
      repoDir,
      {
        'src/cli.ts': 'export const v = 1;\n',
        [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml('0'.repeat(40)),
      },
      'base runtime 1',
    );
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(baseRuntime1) },
      'pin base runtime 1',
    );
    // Simulate a second runtime commit already merged to main (baseRuntime2)
    const baseRuntime2 = await writeAndCommit(
      repoDir,
      { 'src/cli.ts': 'export const v = 2;\n' },
      'base runtime 2 on main',
    );

    // Branch off main for a PR
    git(repoDir, ['checkout', '-b', 'pr-branch']);

    // PR modifies src/ without bumping pin (still at baseRuntime1, behind main's baseRuntime2) -> fails even with --base main!
    await writeAndCommit(repoDir, { 'src/cli.ts': 'export const v = 3;\n' }, 'pr runtime change');
    const staleAgainstBase = checkExampleRef({ repoDir, baseRef: 'main' });
    expect(staleAgainstBase.ok).toBe(false);
    expect(staleAgainstBase.latestRuntimeSha).toBe(baseRuntime2);

    // PR bumps pin to main's baseRuntime2 -> passes against --base main (and GITHUB_BASE_REF=main),
    // while push mode (no base ref) still detects the PR's new runtime commit on HEAD
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(baseRuntime2) },
      'pin baseline to main',
    );
    expect(checkExampleRef({ repoDir, baseRef: 'main' }).ok).toBe(true);
    expect(checkExampleRef({ repoDir, githubBaseRef: 'main' }).ok).toBe(true);
    expect(checkExampleRef({ repoDir }).ok).toBe(false);
  });
});
