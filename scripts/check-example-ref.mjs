#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_EXAMPLE_REL_PATH = 'examples/github-actions/postgres-restore-drill.yml';
export const RUNTIME_PATHS = [
  'src',
  'Dockerfile',
  'package.json',
  'tsconfig.json',
  'tsconfig.build.json',
  'bin',
];

const FULL_SHA_RE = /^[0-9a-f]{40}$/;
const ZERO_SHA = '0'.repeat(40);
const UNSAFE_GIT_REF_RE = /[\s\x00-\x1f\x7f]/;
const BACKUPCERT_REF_LINE_RE = /^\s*BACKUPCERT_REF\s*:\s*(.*)$/;

function firstNonEmpty(...values) {
  for (const val of values) {
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function validateSafeGitRef(ref, label) {
  if (typeof ref !== 'string' || ref.length === 0) {
    return `${label} must not be empty`;
  }
  if (ref.startsWith('-') || UNSAFE_GIT_REF_RE.test(ref)) {
    return `Invalid ${label} "${ref}": git ref must not start with "-" or contain whitespace/control characters`;
  }
  return null;
}

/**
 * Extracts the BACKUPCERT_REF value from a GitHub Actions workflow YAML string.
 * Supports optional matching single/double quotes and optional trailing `# comment`.
 */
export function parseBackupCertRef(yamlContent) {
  const matches = [];
  const lines = yamlContent.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) {
      continue;
    }
    const match = BACKUPCERT_REF_LINE_RE.exec(line);
    if (!match) {
      continue;
    }
    let rawVal = (match[1] ?? '').trim();
    if (rawVal.startsWith('"')) {
      const endQuote = rawVal.indexOf('"', 1);
      if (endQuote === -1) {
        throw new Error('Unterminated double-quoted BACKUPCERT_REF value');
      }
      const trailing = rawVal.slice(endQuote + 1).trim();
      if (trailing.length > 0 && !trailing.startsWith('#')) {
        throw new Error(`Unexpected trailing tokens after BACKUPCERT_REF: "${trailing}"`);
      }
      rawVal = rawVal.slice(1, endQuote).trim();
    } else if (rawVal.startsWith("'")) {
      const endQuote = rawVal.indexOf("'", 1);
      if (endQuote === -1) {
        throw new Error('Unterminated single-quoted BACKUPCERT_REF value');
      }
      const trailing = rawVal.slice(endQuote + 1).trim();
      if (trailing.length > 0 && !trailing.startsWith('#')) {
        throw new Error(`Unexpected trailing tokens after BACKUPCERT_REF: "${trailing}"`);
      }
      rawVal = rawVal.slice(1, endQuote).trim();
    } else {
      const commentIdx = rawVal.search(/\s+#/);
      if (commentIdx !== -1) {
        rawVal = rawVal.slice(0, commentIdx).trim();
      }
    }
    matches.push(rawVal);
  }

  if (matches.length === 0) {
    throw new Error('BACKUPCERT_REF entry not found in example workflow');
  }
  if (matches.length > 1) {
    throw new Error(`Expected exactly one BACKUPCERT_REF entry, found ${matches.length}`);
  }
  return matches[0];
}

/**
 * Validates that a BACKUPCERT_REF string is a full 40-character lowercase hex commit SHA.
 */
export function validatePinnedSha(ref) {
  if (typeof ref !== 'string' || ref.length === 0) {
    return { valid: false, error: 'BACKUPCERT_REF must not be empty' };
  }
  if (!FULL_SHA_RE.test(ref)) {
    return {
      valid: false,
      error: `BACKUPCERT_REF "${ref}" must be a full 40-character lowercase hex commit SHA (mutable branch/tag names and short SHAs are forbidden)`,
    };
  }
  return { valid: true, error: null };
}

function runGit(cwd, args) {
  try {
    const stdout = execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, stdout: stdout.trim(), stderr: '' };
  } catch (err) {
    const stdout = err && typeof err.stdout === 'string' ? err.stdout.trim() : '';
    const stderr =
      err && typeof err.stderr === 'string'
        ? err.stderr.trim()
        : err instanceof Error
          ? err.message
          : String(err);
    return { ok: false, stdout, stderr };
  }
}

function resolveBranchCandidates(repoDir, candidates, errorLabel) {
  for (const candidate of candidates) {
    const check = runGit(repoDir, ['rev-parse', '--verify', `${candidate}^{commit}`]);
    if (check.ok) {
      return { targetRef: candidate, error: null };
    }
  }
  return {
    targetRef: null,
    error: `${errorLabel} could not be resolved as ${candidates.join(' or ')} (ensure actions/checkout uses fetch-depth: 0)`,
  };
}

function resolveHead(repoDir) {
  const headCheck = runGit(repoDir, ['rev-parse', '--verify', 'HEAD^{commit}']);
  if (!headCheck.ok) {
    return { targetRef: null, error: 'Failed to resolve HEAD commit in git repository' };
  }
  return { targetRef: 'HEAD', error: null };
}

/**
 * Resolves the baseline git ref used to locate the latest runtime commit:
 * 1. Explicit `--base <ref>` (highest precedence).
 * 2. `schedule` or `workflow_dispatch` -> strictly `HEAD` (never exempted by `BEFORE_SHA`).
 * 3. `pull_request` (or `GITHUB_BASE_REF` set) -> `origin/${GITHUB_BASE_REF || 'main'}`.
 * 4. `push` to branch `main` -> valid non-zero `BEFORE_SHA`, or `HEAD` if empty/all-zeros.
 * 5. `push` to non-`main` branch (e.g. `feat/**`) -> `origin/main`.
 * 6. `push` to tag (e.g. `v*`) or local invocation -> `HEAD`.
 */
export function resolveTargetRef(repoDir, options = {}) {
  const explicitBaseRef = firstNonEmpty(options.baseRef);
  if (explicitBaseRef) {
    const unsafeErr = validateSafeGitRef(explicitBaseRef, '--base ref');
    if (unsafeErr) {
      return { targetRef: null, error: unsafeErr };
    }
    const check = runGit(repoDir, ['rev-parse', '--verify', `${explicitBaseRef}^{commit}`]);
    if (!check.ok) {
      return {
        targetRef: null,
        error: `Configured --base ref "${explicitBaseRef}" could not be resolved as a git commit (ensure fetch-depth: 0 is configured)`,
      };
    }
    return { targetRef: explicitBaseRef, error: null };
  }

  const eventName = firstNonEmpty(options.eventName);
  if (eventName === 'schedule' || eventName === 'workflow_dispatch') {
    return resolveHead(repoDir);
  }

  const githubBaseRef = firstNonEmpty(options.githubBaseRef);

  if (eventName === 'pull_request' || githubBaseRef) {
    const baseName = githubBaseRef ?? 'main';
    const unsafeErr = validateSafeGitRef(baseName, 'GITHUB_BASE_REF');
    if (unsafeErr) {
      return { targetRef: null, error: unsafeErr };
    }
    return resolveBranchCandidates(
      repoDir,
      [`origin/${baseName}`, baseName],
      `Pull request base ref "${baseName}"`,
    );
  }

  const refType = firstNonEmpty(options.refType);
  const refName = firstNonEmpty(options.refName);
  const beforeSha = firstNonEmpty(options.beforeSha);

  if (eventName === 'push' && refType === 'branch') {
    if (refName === 'main') {
      if (beforeSha && beforeSha !== ZERO_SHA) {
        if (!FULL_SHA_RE.test(beforeSha)) {
          return {
            targetRef: null,
            error: `Invalid BEFORE_SHA "${beforeSha}": must be a full 40-character lowercase hex commit SHA`,
          };
        }
        const beforeType = runGit(repoDir, ['cat-file', '-t', beforeSha]);
        if (!beforeType.ok || beforeType.stdout !== 'commit') {
          return {
            targetRef: null,
            error: `BEFORE_SHA "${beforeSha}" does not resolve to a git commit (ensure actions/checkout uses fetch-depth: 0)`,
          };
        }
        return { targetRef: beforeSha, error: null };
      }
      return resolveHead(repoDir);
    }

    return resolveBranchCandidates(
      repoDir,
      ['origin/main', 'main'],
      `Branch push baseline for "${refName ?? 'unknown'}"`,
    );
  }

  return resolveHead(repoDir);
}

/**
 * Verifies that BACKUPCERT_REF in the example workflow is a full 40-char commit SHA
 * referencing a real commit object (not an annotated tag), is an ancestor of HEAD, and is
 * equal to or a descendant of the latest commit touching shippable runtime files on the
 * resolved target ref.
 */
export function checkExampleRef(options = {}) {
  const repoDir = path.resolve(options.repoDir ?? process.cwd());
  const exampleRelPath = options.exampleRelPath ?? DEFAULT_EXAMPLE_REL_PATH;
  const runtimePaths = options.runtimePaths ?? RUNTIME_PATHS;
  const exampleAbsPath = path.resolve(repoDir, exampleRelPath);

  if (!fs.existsSync(exampleAbsPath)) {
    return {
      ok: false,
      pinnedRef: null,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [`Example workflow file not found: ${exampleRelPath}`],
    };
  }

  let pinnedRef;
  try {
    const yamlContent = fs.readFileSync(exampleAbsPath, 'utf8');
    pinnedRef = parseBackupCertRef(yamlContent);
  } catch (err) {
    return {
      ok: false,
      pinnedRef: null,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  const shaCheck = validatePinnedSha(pinnedRef);
  if (!shaCheck.valid) {
    return {
      ok: false,
      pinnedRef,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [shaCheck.error],
    };
  }

  const objectType = runGit(repoDir, ['cat-file', '-t', pinnedRef]);
  if (!objectType.ok) {
    return {
      ok: false,
      pinnedRef,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [
        `Pinned BACKUPCERT_REF commit ${pinnedRef} does not exist in git history (ensure fetch-depth: 0 is set and the commit SHA is valid)`,
      ],
    };
  }
  if (objectType.stdout !== 'commit') {
    return {
      ok: false,
      pinnedRef,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [
        `Pinned BACKUPCERT_REF ${pinnedRef} resolves to a git "${objectType.stdout}" object, not a commit (annotated tag object SHAs are forbidden; pin the underlying commit SHA instead)`,
      ],
    };
  }

  const isAncestorOfHead = runGit(repoDir, ['merge-base', '--is-ancestor', pinnedRef, 'HEAD']);
  if (!isAncestorOfHead.ok) {
    return {
      ok: false,
      pinnedRef,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [`Pinned BACKUPCERT_REF commit ${pinnedRef} is not an ancestor of HEAD`],
    };
  }

  const resolvedTarget = resolveTargetRef(repoDir, {
    baseRef: options.baseRef,
    githubBaseRef: options.githubBaseRef,
    eventName: options.eventName,
    refType: options.refType,
    refName: options.refName,
    beforeSha: options.beforeSha,
  });
  if (!resolvedTarget.targetRef) {
    return {
      ok: false,
      pinnedRef,
      targetRef: null,
      latestRuntimeSha: null,
      errors: [resolvedTarget.error ?? 'Failed to resolve target git ref'],
    };
  }
  const targetRef = resolvedTarget.targetRef;

  const latestRuntimeRes = runGit(repoDir, [
    'log',
    '-n',
    '1',
    '--format=%H',
    targetRef,
    '--',
    ...runtimePaths,
  ]);
  if (!latestRuntimeRes.ok) {
    return {
      ok: false,
      pinnedRef,
      targetRef,
      latestRuntimeSha: null,
      errors: [`Failed to inspect runtime commit history on ${targetRef}: ${latestRuntimeRes.stderr}`],
    };
  }

  const latestRuntimeSha = latestRuntimeRes.stdout.length > 0 ? latestRuntimeRes.stdout : null;
  if (latestRuntimeSha) {
    const isFresh = runGit(repoDir, ['merge-base', '--is-ancestor', latestRuntimeSha, pinnedRef]);
    if (!isFresh.ok) {
      const subjectRes = runGit(repoDir, ['show', '-s', '--format=%s', latestRuntimeSha]);
      const subjectSuffix = subjectRes.ok && subjectRes.stdout ? ` ("${subjectRes.stdout}")` : '';
      return {
        ok: false,
        pinnedRef,
        targetRef,
        latestRuntimeSha,
        errors: [
          `Stale BACKUPCERT_REF in ${exampleRelPath}: pinned ${pinnedRef} is behind latest runtime commit ${latestRuntimeSha}${subjectSuffix} on ${targetRef}. Update BACKUPCERT_REF to ${latestRuntimeSha} or a newer commit.`,
        ],
      };
    }
  }

  return {
    ok: true,
    pinnedRef,
    targetRef,
    latestRuntimeSha,
    errors: [],
  };
}

function parseCliFlags(argv) {
  let baseRef = null;
  let exampleRelPath = DEFAULT_EXAMPLE_REL_PATH;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--base') {
      const val = argv[++i];
      if (!val || val.trim().length === 0) {
        throw new Error('Flag --base requires a non-empty git ref');
      }
      const trimmed = val.trim();
      const unsafeErr = validateSafeGitRef(trimmed, '--base ref');
      if (unsafeErr) {
        throw new Error(unsafeErr);
      }
      baseRef = trimmed;
    } else if (arg.startsWith('--base=')) {
      const val = arg.slice('--base='.length).trim();
      if (val.length === 0) {
        throw new Error('Flag --base requires a non-empty git ref');
      }
      const unsafeErr = validateSafeGitRef(val, '--base ref');
      if (unsafeErr) {
        throw new Error(unsafeErr);
      }
      baseRef = val;
    } else if (arg === '--file') {
      const val = argv[++i];
      if (!val || val.trim().length === 0) {
        throw new Error('Flag --file requires a non-empty file path');
      }
      exampleRelPath = val.trim();
    } else if (arg.startsWith('--file=')) {
      const val = arg.slice('--file='.length).trim();
      if (val.length === 0) {
        throw new Error('Flag --file requires a non-empty file path');
      }
      exampleRelPath = val;
    } else {
      throw new Error(`Unknown argument: "${arg}"`);
    }
  }

  return { baseRef, exampleRelPath };
}

function isDirectInvocation() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  }
}

if (isDirectInvocation()) {
  try {
    const { baseRef, exampleRelPath } = parseCliFlags(process.argv.slice(2));
    const result = checkExampleRef({
      repoDir: process.cwd(),
      exampleRelPath,
      baseRef,
      githubBaseRef: firstNonEmpty(process.env.GITHUB_BASE_REF),
      eventName: firstNonEmpty(process.env.EVENT_NAME, process.env.GITHUB_EVENT_NAME),
      refType: firstNonEmpty(process.env.REF_TYPE, process.env.GITHUB_REF_TYPE),
      refName: firstNonEmpty(process.env.REF_NAME, process.env.GITHUB_REF_NAME),
      beforeSha: firstNonEmpty(process.env.BEFORE_SHA),
    });
    if (!result.ok) {
      for (const err of result.errors) {
        process.stderr.write(`Error: ${err}\n`);
      }
      process.exit(1);
    }
    process.stdout.write(
      `OK: ${exampleRelPath} BACKUPCERT_REF=${result.pinnedRef} is valid and fresh against ${result.targetRef} (latest runtime commit: ${result.latestRuntimeSha ?? 'none'})\n`,
    );
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }
}
