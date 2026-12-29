export const TOOL_NAME = 'backupcert';
export const TOOL_VERSION = '0.1.0';
export const SCHEMA_VERSION = '1.0.0';
export const DEFAULT_PG_IMAGE = 'postgres:16-alpine';
export const DEFAULT_OUT_DIR = './backupcert-evidence';
export const DEFAULT_TIMEOUT_SECONDS = 300;
export const DEFAULT_FRAMEWORKS = ['SOC2-A1.3', 'ISO27001-8.13', 'DORA-Art12'] as const;

export type BackupFormat = 'custom' | 'tar' | 'plain' | 'plain-gz';
export type FormatOption = 'auto' | BackupFormat;
export type SigningKeyMode = 'provided' | 'ephemeral';
export type RowOperator = '>=' | '==' | '>' | '<=' | '<';
export type RestoreTool = 'pg_restore' | 'psql';

export type RestoreDiagnosticCode =
  | 'missing_extension_or_search_path'
  | 'missing_role_or_ownership'
  | 'timescaledb_compressed_hypertable'
  | 'pg_version_mismatch';

export interface RestoreFailureDiagnostic {
  code: RestoreDiagnosticCode;
  hint: string;
}

export interface RowAssertionSpec {
  raw: string;
  schema: string;
  table: string;
  operator: RowOperator;
  expectedCount: number;
}

export interface SqlAssertionSpec {
  raw: string;
  name: string;
  sql: string;
}

export interface TableInventoryEntry {
  schema: string;
  table: string;
  columnCount: number;
  rowCount: number;
}

export interface ExtensionInventoryEntry {
  name: string;
  version: string;
  schema: string | null;
}

export interface AssertionResult {
  type: 'rows' | 'sql' | 'rto';
  name: string;
  passed: boolean;
  expected: string;
  actual: string | number | null;
  detail: string;
}

export interface BackupCertReport {
  tool: {
    name: string;
    version: string;
  };
  drillId: string;
  timestampUtc: string;
  label: string | null;
  status: 'PASS' | 'FAIL';
  frameworks: string[];
  backup: {
    fileName: string;
    sizeBytes: number;
    sha256: string;
    detectedFormat: BackupFormat;
    formatUsed: BackupFormat;
  };
  environment: {
    pgImage: string;
    postgresVersion: string | null;
    networkMode: 'none';
    containerDestroyed: boolean;
    keepContainer: boolean;
  };
  timing: {
    bootDurationMs: number;
    restoreDurationMs: number;
    verificationDurationMs: number;
    rtoMs: number;
    rtoTargetMs: number | null;
    rtoWithinTarget: boolean | null;
  };
  restore: {
    success: boolean;
    exitCode: number | null;
    errorSummary: string | null;
    tool?: RestoreTool;
    flags?: string[];
    exitOnError?: boolean;
    noOwner?: boolean;
    noPrivileges?: boolean;
    diagnostics?: RestoreFailureDiagnostic[];
  };
  inventory: {
    schemaCount: number;
    tableCount: number;
    emptyTableCount?: number;
    totalRows: number;
    tables: TableInventoryEntry[];
    extensions?: ExtensionInventoryEntry[];
  };
  assertions: AssertionResult[];
  signing: {
    keyMode: SigningKeyMode;
    algorithm: 'Ed25519';
    publicKeyFingerprintSha256: string;
  };
}

export interface ReportSignature {
  algorithm: 'Ed25519';
  keyMode: SigningKeyMode;
  publicKeyPem: string;
  publicKeyFingerprintSha256: string;
  payloadSha256: string;
  valueBase64: string;
}

export interface SignedReportEnvelope {
  schemaVersion: string;
  report: BackupCertReport;
  signature: ReportSignature;
}

export interface VerifySigResult {
  valid: boolean;
  usedPinnedKey: boolean;
  warning: string | null;
  errors: string[];
  payloadSha256: string | null;
  publicKeyFingerprintSha256: string | null;
  keyMode: string | null;
  status: string | null;
  drillId: string | null;
}
