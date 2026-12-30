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
  resolveTargetRef,
  validatePinnedSha,
} from '../../scripts/check-example-ref.mjs';

const SCRIPT_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../scripts/check-example-ref.mjs',
);

const ZERO_SHA = '0'.repeat(40);

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function cleanCiEnv(overrides: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const key of [
    'EVENT_NAME',
    'GITHUB_EVENT_NAME',
    'REF_TYPE',
    'GITHUB_REF_TYPE',
    'REF_NAME',
    'GITHUB_REF_NAME',
    'BEFORE_SHA',
    'GITHUB_BASE_REF',
  ]) {
    delete env[key];
  }
  return { ...env, ...overrides };
}

function runScript(
  repoDir: string,
  args: string[] = [],
  envOverrides: Record<string, string> = {},
): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [SCRIPT_PATH, ...args], {
      cwd: repoDir,
      env: cleanCiEnv(envOverrides),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return {
      status: typeof e.status === 'number' ? e.status : 1,
      stdout: typeof e.stdout === 'string' ? e.stdout : '',
      stderr: typeof e.stderr === 'string' ? e.stderr : '',
    };
  }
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

function setOriginMain(repoDir: string, sha: string): void {
  git(repoDir, ['update-ref', 'refs/remotes/origin/main', sha]);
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

  it('passes for fresh pin equal to or descending from latest runtime commit, rejects stale/non-SHA/annotated-tag SHAs, and enforces local HEAD validation', async () => {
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

    // Annotated tag object SHA -> rejected because git cat-file -t returns "tag", not "commit"
    git(repoDir, ['tag', '-a', 'v0.1.0-annotated', runtime1, '-m', 'annotated release tag']);
    const annotatedTagObjSha = git(repoDir, ['rev-parse', 'v0.1.0-annotated']);
    expect(git(repoDir, ['cat-file', '-t', annotatedTagObjSha])).toBe('tag');
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(annotatedTagObjSha) },
      'pin annotated tag object sha',
    );
    const annotatedTagRes = checkExampleRef({ repoDir });
    expect(annotatedTagRes.ok).toBe(false);
    expect(annotatedTagRes.errors[0]).toContain('git "tag" object, not a commit');

    // Pin equal to runtime1 (with trailing `# v0.1.0` comment) -> passes
    const pinnedEqualCommit = await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(`${runtime1} # v0.1.0`) },
      'pin to runtime1',
    );
    const equalRes = checkExampleRef({ repoDir });
    expect(equalRes.ok).toBe(true);
    expect(equalRes.pinnedRef).toBe(runtime1);
    expect(equalRes.targetRef).toBe('HEAD');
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

    // New runtime commit without updating pin -> local run (no CI env vars) strictly checks HEAD and fails
    const runtime2 = await writeAndCommit(
      repoDir,
      { 'src/cli.ts': 'export const v = 2;\n' },
      'security fix in src/cli.ts',
    );
    const staleRes = checkExampleRef({ repoDir });
    expect(staleRes.ok).toBe(false);
    expect(staleRes.targetRef).toBe('HEAD');
    expect(staleRes.latestRuntimeSha).toBe(runtime2);
    expect(staleRes.errors[0]).toContain('Stale BACKUPCERT_REF');
    expect(staleRes.errors[0]).toContain(runtime2);

    // CLI local invocation (clean env, no CI vars) exits 1 on stale pin
    const cliStale = runScript(repoDir);
    expect(cliStale.status).toBe(1);
    expect(cliStale.stderr).toContain('Stale BACKUPCERT_REF');

    // Reject flag-injection in --base
    const cliFlagInject = runScript(repoDir, ['--base', '--all']);
    expect(cliFlagInject.status).toBe(2);
    expect(cliFlagInject.stderr).toContain('must not start with "-"');
    expect(resolveTargetRef(repoDir, { baseRef: '--all' }).targetRef).toBeNull();

    // Update pin to runtime2 -> passes locally both programmatically and via CLI
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(`${runtime2} # v0.1.1`) },
      'bump BACKUPCERT_REF to runtime2',
    );
    expect(checkExampleRef({ repoDir }).ok).toBe(true);
    const cliFresh = runScript(repoDir);
    expect(cliFresh.status).toBe(0);
    expect(cliFresh.stdout).toContain(`BACKUPCERT_REF=${runtime2}`);
    expect(cliFresh.stdout).toContain('against HEAD');
  });

  it('resolves target baseline deterministically for pull_request and push to feat/** against origin/main', async () => {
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
    const baseRuntime2 = await writeAndCommit(
      repoDir,
      { 'src/cli.ts': 'export const v = 2;\n' },
      'base runtime 2 on main',
    );
    setOriginMain(repoDir, baseRuntime2);

    // Branch off main for a PR / feat/** branch
    git(repoDir, ['checkout', '-b', 'feat/test']);

    // Branch edits src/ while BACKUPCERT_REF is still stale behind origin/main (baseRuntime1 < baseRuntime2)
    await writeAndCommit(repoDir, { 'src/cli.ts': 'export const v = 3;\n' }, 'feat runtime change');

    // 1. pull_request against origin/main -> fails (stale behind origin/main)
    const prStale = checkExampleRef({
      repoDir,
      eventName: 'pull_request',
      githubBaseRef: 'main',
    });
    expect(prStale.ok).toBe(false);
    expect(prStale.targetRef).toBe('origin/main');
    expect(prStale.latestRuntimeSha).toBe(baseRuntime2);

    // 2. push to feat/test -> validates against origin/main and fails when behind origin/main
    const featStale = checkExampleRef({
      repoDir,
      eventName: 'push',
      refType: 'branch',
      refName: 'feat/test',
    });
    expect(featStale.ok).toBe(false);
    expect(featStale.targetRef).toBe('origin/main');
    expect(featStale.latestRuntimeSha).toBe(baseRuntime2);

    // Bump pin to origin/main baseline (baseRuntime2) while feat/test still has its own runtime edit
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(baseRuntime2) },
      'pin baseline to origin/main',
    );

    // 1b. pull_request via CLI env -> passes against origin/main
    const prFreshCli = runScript(repoDir, [], {
      EVENT_NAME: 'pull_request',
      GITHUB_BASE_REF: 'main',
    });
    expect(prFreshCli.status).toBe(0);
    expect(prFreshCli.stdout).toContain('against origin/main');

    // 2b. push to feat/test via CLI env -> passes against origin/main without self-blocking
    const featFreshCli = runScript(repoDir, [], {
      EVENT_NAME: 'push',
      REF_TYPE: 'branch',
      REF_NAME: 'feat/test',
    });
    expect(featFreshCli.status).toBe(0);
    expect(featFreshCli.stdout).toContain('against origin/main');

    // Explicit --base overrides CI env vars (highest precedence)
    const overrideRes = resolveTargetRef(repoDir, {
      baseRef: 'HEAD',
      eventName: 'pull_request',
      githubBaseRef: 'main',
    });
    expect(overrideRes.targetRef).toBe('HEAD');
    expect(checkExampleRef({ repoDir, baseRef: 'HEAD' }).ok).toBe(false);
  });

  it('handles push to main with BEFORE_SHA (allows first runtime merge, blocks consecutive unpinned runtime merge, falls back to HEAD on empty/zero BEFORE_SHA) and push to v* tag strictly against HEAD', async () => {
    const repoDir = await initTempRepo();
    tempDirs.push(repoDir);

    // Baseline on main: runtime0 pinned cleanly
    const runtime0 = await writeAndCommit(
      repoDir,
      {
        'src/cli.ts': 'export const v = 0;\n',
        [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(ZERO_SHA),
      },
      'initial runtime 0',
    );
    const mainBeforePr13 = await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(runtime0) },
      'pin runtime 0',
    );

    // First runtime merge onto main (simulates PR #13 merged onto main while BACKUPCERT_REF matches mainBeforePr13's runtime0)
    const pr13Merge = await writeAndCommit(
      repoDir,
      { 'src/cli.ts': 'export const v = 13;\n' },
      'PR #13 security fix',
    );

    // 3a. push to main with BEFORE_SHA=mainBeforePr13 -> PASSES (allows post-merge CI + Docker E2E on PR #13)
    const firstMergePush = runScript(repoDir, [], {
      EVENT_NAME: 'push',
      REF_TYPE: 'branch',
      REF_NAME: 'main',
      BEFORE_SHA: mainBeforePr13,
    });
    expect(firstMergePush.status).toBe(0);
    expect(firstMergePush.stdout).toContain(`against ${mainBeforePr13}`);

    // 4. push to main with empty or all-zeros BEFORE_SHA -> falls back to HEAD and catches unpinned runtime commit
    const emptyBefore = checkExampleRef({
      repoDir,
      eventName: 'push',
      refType: 'branch',
      refName: 'main',
      beforeSha: '',
    });
    expect(emptyBefore.ok).toBe(false);
    expect(emptyBefore.targetRef).toBe('HEAD');

    const zeroBefore = checkExampleRef({
      repoDir,
      eventName: 'push',
      refType: 'branch',
      refName: 'main',
      beforeSha: ZERO_SHA,
    });
    expect(zeroBefore.ok).toBe(false);
    expect(zeroBefore.targetRef).toBe('HEAD');

    // Malformed BEFORE_SHA fails closed
    const badBefore = checkExampleRef({
      repoDir,
      eventName: 'push',
      refType: 'branch',
      refName: 'main',
      beforeSha: '--all',
    });
    expect(badBefore.ok).toBe(false);
    expect(badBefore.errors[0]).toContain('Invalid BEFORE_SHA');

    // 5a. push to v* tag while HEAD has unpinned runtime commit -> strictly validates against HEAD and FAILS
    const staleTagPush = runScript(repoDir, [], {
      EVENT_NAME: 'push',
      REF_TYPE: 'tag',
      REF_NAME: 'v0.1.1',
      BEFORE_SHA: mainBeforePr13,
    });
    expect(staleTagPush.status).toBe(1);
    expect(staleTagPush.stderr).toContain('Stale BACKUPCERT_REF');
    expect(staleTagPush.stderr).toContain('on HEAD');

    // 3b. Consecutive unpinned runtime merge onto main (simulates PR #15 merged when BEFORE_SHA=pr13Merge already had runtime edits) -> FAILS!
    await writeAndCommit(
      repoDir,
      { 'src/cli.ts': 'export const v = 15;\n' },
      'PR #15 consecutive runtime change without pinning PR #13',
    );
    const consecutiveUnpinnedPush = runScript(repoDir, [], {
      EVENT_NAME: 'push',
      REF_TYPE: 'branch',
      REF_NAME: 'main',
      BEFORE_SHA: pr13Merge,
    });
    expect(consecutiveUnpinnedPush.status).toBe(1);
    expect(consecutiveUnpinnedPush.stderr).toContain('Stale BACKUPCERT_REF');
    expect(consecutiveUnpinnedPush.stderr).toContain(pr13Merge);

    // 5b. Pin BACKUPCERT_REF to latest runtime commit -> push to v* tag PASSES against HEAD
    const latestRuntime = git(repoDir, ['rev-parse', 'HEAD']);
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(`${latestRuntime} # v0.1.1`) },
      'pin BACKUPCERT_REF before release tag',
    );
    const freshTagPush = runScript(repoDir, [], {
      EVENT_NAME: 'push',
      REF_TYPE: 'tag',
      REF_NAME: 'v0.1.1',
    });
    expect(freshTagPush.status).toBe(0);
    expect(freshTagPush.stdout).toContain('against HEAD');
  });

  it('enforces strict HEAD drift checks with no BEFORE_SHA exemption for schedule and workflow_dispatch (BC-R6B-01)', async () => {
    const repoDir = await initTempRepo();
    tempDirs.push(repoDir);

    const runtime1 = await writeAndCommit(
      repoDir,
      {
        'src/cli.ts': 'export const v = 1;\n',
        [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(ZERO_SHA),
      },
      'runtime 1',
    );
    const cleanMain = await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(runtime1) },
      'pin runtime 1',
    );
    // Subsequent runtime commit leaves BACKUPCERT_REF stale behind HEAD
    const runtime2 = await writeAndCommit(
      repoDir,
      { 'src/docker.ts': 'export const v = 2;\n' },
      'runtime 2 security fix',
    );

    for (const eventName of ['schedule', 'workflow_dispatch'] as const) {
      // Even if BEFORE_SHA is populated with an older clean commit, schedule/workflow_dispatch MUST resolve to HEAD and FAIL
      const resolvedWithBefore = resolveTargetRef(repoDir, {
        eventName,
        refType: 'branch',
        refName: 'main',
        beforeSha: cleanMain,
      });
      expect(resolvedWithBefore, eventName).toEqual({ targetRef: 'HEAD', error: null });

      const checkWithBefore = checkExampleRef({
        repoDir,
        eventName,
        refType: 'branch',
        refName: 'main',
        beforeSha: cleanMain,
      });
      expect(checkWithBefore.ok, `${eventName} with BEFORE_SHA`).toBe(false);
      expect(checkWithBefore.targetRef, eventName).toBe('HEAD');
      expect(checkWithBefore.latestRuntimeSha, eventName).toBe(runtime2);

      const cliWithBefore = runScript(repoDir, [], {
        EVENT_NAME: eventName,
        REF_TYPE: 'branch',
        REF_NAME: 'main',
        BEFORE_SHA: cleanMain,
      });
      expect(cliWithBefore.status, `${eventName} CLI with BEFORE_SHA`).toBe(1);
      expect(cliWithBefore.stderr, eventName).toContain('Stale BACKUPCERT_REF');
      expect(cliWithBefore.stderr, eventName).toContain('on HEAD');

      // Empty BEFORE_SHA also resolves to HEAD and fails when stale
      const cliEmptyBefore = runScript(repoDir, [], {
        EVENT_NAME: eventName,
        REF_TYPE: 'branch',
        REF_NAME: 'main',
        BEFORE_SHA: '',
      });
      expect(cliEmptyBefore.status, `${eventName} CLI empty BEFORE_SHA`).toBe(1);
      expect(cliEmptyBefore.stderr, eventName).toContain('on HEAD');
    }

    // Once BACKUPCERT_REF is updated to runtime2, both schedule and workflow_dispatch PASS against HEAD
    await writeAndCommit(
      repoDir,
      { [DEFAULT_EXAMPLE_REL_PATH]: makeWorkflowYaml(runtime2) },
      'pin runtime 2',
    );
    for (const eventName of ['schedule', 'workflow_dispatch'] as const) {
      const cliFresh = runScript(repoDir, [], {
        EVENT_NAME: eventName,
        REF_TYPE: 'branch',
        REF_NAME: 'main',
        BEFORE_SHA: cleanMain,
      });
      expect(cliFresh.status, `${eventName} fresh`).toBe(0);
      expect(cliFresh.stdout, eventName).toContain('against HEAD');
    }
  });
});
