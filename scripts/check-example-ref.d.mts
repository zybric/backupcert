export declare const DEFAULT_EXAMPLE_REL_PATH: string;
export declare const RUNTIME_PATHS: string[];

export interface ResolveTargetRefOptions {
  baseRef?: string | null;
  githubBaseRef?: string | null;
  eventName?: string | null;
  refType?: string | null;
  refName?: string | null;
  beforeSha?: string | null;
}

export interface ResolveTargetRefResult {
  targetRef: string | null;
  error: string | null;
}

export interface CheckExampleRefOptions extends ResolveTargetRefOptions {
  repoDir?: string;
  exampleRelPath?: string;
  runtimePaths?: string[];
}

export interface CheckExampleRefResult {
  ok: boolean;
  pinnedRef: string | null;
  targetRef: string | null;
  latestRuntimeSha: string | null;
  errors: string[];
}

export declare function parseBackupCertRef(yamlContent: string): string;
export declare function validatePinnedSha(ref: string): { valid: boolean; error: string | null };
export declare function resolveTargetRef(
  repoDir: string,
  options?: ResolveTargetRefOptions,
): ResolveTargetRefResult;
export declare function checkExampleRef(options?: CheckExampleRefOptions): CheckExampleRefResult;
