export declare const DEFAULT_EXAMPLE_REL_PATH: string;
export declare const RUNTIME_PATHS: string[];

export interface CheckExampleRefOptions {
  repoDir?: string;
  exampleRelPath?: string;
  baseRef?: string | null;
  githubBaseRef?: string | null;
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
export declare function checkExampleRef(options?: CheckExampleRefOptions): CheckExampleRefResult;
