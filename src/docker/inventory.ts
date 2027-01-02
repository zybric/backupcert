import { sanitizeScalarValue } from '../assertions.js';
import { stripUnsafeControlAndBidi } from '../sanitize.js';
import { ExtensionInventoryEntry, TableInventoryEntry } from '../types.js';
import {
  EphemeralContainer,
  getContainerSecrets,
  remainingTimeoutMs,
  runReadOnlyPsql,
} from './process.js';
import { sanitizeStderr } from './stderr-redaction.js';

export async function queryPostgresVersion(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<string | null> {
  const res = await runReadOnlyPsql(container, 'SELECT pg_catalog.version()', timeoutMs, {
    statementTimeoutMs: 10000,
    searchPath: 'pg_catalog',
  });
  if (res.exitCode !== 0) {
    return null;
  }
  const line = res.stdout.trim().split(/\r?\n/)[0]?.trim();
  return line || null;
}

export const INVENTORY_WITH_XPATH_SQL = `
SELECT COALESCE(pg_catalog.json_agg(t ORDER BY t.schema_name, t.table_name), '[]'::pg_catalog.json)
FROM (
  SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    (
      SELECT pg_catalog.count(*)::bigint
      FROM pg_catalog.pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    ) AS column_count,
    (pg_catalog.xpath('/row/cnt/text()', pg_catalog.query_to_xml(pg_catalog.format('SELECT pg_catalog.count(*) AS cnt FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text::bigint AS row_count
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND n.nspname NOT LIKE 'pg_temp_%'
) t
`;

export const INVENTORY_METADATA_ONLY_SQL = `
SELECT COALESCE(pg_catalog.json_agg(t ORDER BY t.schema_name, t.table_name), '[]'::pg_catalog.json)
FROM (
  SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    (
      SELECT pg_catalog.count(*)::bigint
      FROM pg_catalog.pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    ) AS column_count
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND n.nspname NOT LIKE 'pg_temp_%'
) t
`;

export const EXTENSIONS_INVENTORY_SQL = `
SELECT COALESCE(pg_catalog.json_agg(e ORDER BY e.ext_name), '[]'::pg_catalog.json)
FROM (
  SELECT
    ext.extname AS ext_name,
    ext.extversion AS ext_version,
    n.nspname AS ext_schema
  FROM pg_catalog.pg_extension ext
  LEFT JOIN pg_catalog.pg_namespace n ON n.oid = ext.extnamespace
) e
`;

export const MAX_EXTENSIONS_INVENTORY = 256;

/**
 * Parses and sanitizes structural PostgreSQL extension inventory metadata returned
 * by EXTENSIONS_INVENTORY_SQL. Strips ANSI/control/bidi characters, bounds entry
 * count and scalar lengths, and sorts deterministically by extension name.
 */
export function parseRestoredExtensionsJson(stdout: string): ExtensionInventoryEntry[] {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return [];
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    return [];
  }

  const compareExtensions = (a: ExtensionInventoryEntry, b: ExtensionInventoryEntry): number => {
    if (a.name !== b.name) {
      return a.name < b.name ? -1 : 1;
    }
    if (a.version !== b.version) {
      return a.version < b.version ? -1 : 1;
    }
    const sa = a.schema ?? '';
    const sb = b.schema ?? '';
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  };

  const entries: ExtensionInventoryEntry[] = [];
  const compactionThreshold = MAX_EXTENSIONS_INVENTORY * 4;
  for (const item of parsed) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.ext_name !== 'string') {
      continue;
    }
    const name = sanitizeScalarValue(rec.ext_name);
    if (!name) {
      continue;
    }
    const version =
      typeof rec.ext_version === 'string' ? sanitizeScalarValue(rec.ext_version) : '';
    const schemaRaw =
      typeof rec.ext_schema === 'string' ? sanitizeScalarValue(rec.ext_schema) : '';
    entries.push({
      name,
      version,
      schema: schemaRaw || null,
    });
    if (entries.length >= compactionThreshold) {
      entries.sort(compareExtensions);
      entries.length = MAX_EXTENSIONS_INVENTORY;
    }
  }

  entries.sort(compareExtensions);
  if (entries.length > MAX_EXTENSIONS_INVENTORY) {
    entries.length = MAX_EXTENSIONS_INVENTORY;
  }

  return entries;
}

export async function inspectRestoredExtensions(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<ExtensionInventoryEntry[]> {
  const res = await runReadOnlyPsql(container, EXTENSIONS_INVENTORY_SQL, timeoutMs, {
    statementTimeoutMs: Math.min(10000, timeoutMs),
    searchPath: 'pg_catalog',
  });
  if (res.exitCode !== 0) {
    const cleaned = sanitizeStderr(res.stderr, getContainerSecrets(container), {
      truncated: res.stderrTruncated,
    });
    throw new Error(`Failed to inspect restored PostgreSQL extensions: ${cleaned}`);
  }
  return parseRestoredExtensionsJson(res.stdout);
}

export function quotePgIdentifier(ident: string): string {
  if (ident.includes('\0')) {
    throw new Error('PostgreSQL identifier cannot contain NUL byte');
  }
  return `"${ident.replace(/"/g, '""')}"`;
}

function parseNonNegativeSafeInt(value: unknown, fieldName: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(
      `Invalid ${fieldName} in restored inventory JSON: expected a non-negative safe integer`,
    );
  }
  return value;
}

function parseNonNegativeSafeIntString(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName} in restored inventory output: expected a non-negative safe integer`,
    );
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(
      `Invalid ${fieldName} in restored inventory output: value exceeds MAX_SAFE_INTEGER`,
    );
  }
  return parsed;
}

export interface RestoredTableInventoryEntry extends TableInventoryEntry {
  rawSchema: string;
  rawTable: string;
}

/**
 * Parses and sanitizes restored table inventory JSON returned by INVENTORY_WITH_XPATH_SQL.
 * Validates array/object structure and non-negative safe integer counts, preserves exact
 * raw PostgreSQL identifiers (`rawSchema`/`rawTable`) for assertion matching and distinct
 * schema counting, and strips ANSI escape sequences, C0/C1 control characters, Unicode BiDi
 * controls, and lone UTF-16 surrogates from display fields (`schema`/`table`).
 */
export function parseRestoredInventoryJson(stdout: string): RestoredTableInventoryEntry[] {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return [];
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid restored inventory JSON: expected an array');
  }

  const entries: RestoredTableInventoryEntry[] = [];
  for (const item of parsed) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new Error('Invalid restored inventory JSON: expected object entries');
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.schema_name !== 'string' || typeof rec.table_name !== 'string') {
      throw new Error(
        'Invalid restored inventory JSON: each entry must have string schema_name and table_name',
      );
    }
    entries.push({
      rawSchema: rec.schema_name,
      rawTable: rec.table_name,
      schema: stripUnsafeControlAndBidi(rec.schema_name),
      table: stripUnsafeControlAndBidi(rec.table_name),
      columnCount: parseNonNegativeSafeInt(rec.column_count, 'column_count'),
      rowCount: parseNonNegativeSafeInt(rec.row_count, 'row_count'),
    });
  }
  return entries;
}

function parseRestoredInventoryMetadataJson(stdout: string): Array<{
  rawSchema: string;
  rawTable: string;
  schema: string;
  table: string;
  columnCount: number;
}> {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return [];
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid restored inventory metadata JSON: expected an array');
  }

  const entries: Array<{
    rawSchema: string;
    rawTable: string;
    schema: string;
    table: string;
    columnCount: number;
  }> = [];
  for (const item of parsed) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new Error('Invalid restored inventory metadata JSON: expected object entries');
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.schema_name !== 'string' || typeof rec.table_name !== 'string') {
      throw new Error(
        'Invalid restored inventory metadata JSON: each entry must have string schema_name and table_name',
      );
    }
    entries.push({
      rawSchema: rec.schema_name,
      rawTable: rec.table_name,
      schema: stripUnsafeControlAndBidi(rec.schema_name),
      table: stripUnsafeControlAndBidi(rec.table_name),
      columnCount: parseNonNegativeSafeInt(rec.column_count, 'column_count'),
    });
  }
  return entries;
}

export async function inspectRestoredInventory(
  container: EphemeralContainer,
  deadlineMs: number,
): Promise<RestoredTableInventoryEntry[]> {
  const fastTimeout = remainingTimeoutMs(deadlineMs);
  const fastRes = await runReadOnlyPsql(container, INVENTORY_WITH_XPATH_SQL, fastTimeout, {
    statementTimeoutMs: fastTimeout,
    searchPath: 'pg_catalog',
  });
  if (fastRes.exitCode === 0) {
    return parseRestoredInventoryJson(fastRes.stdout);
  }

  // Fallback for custom Postgres builds compiled without libxml; uses -c (never stdin)
  // and safe PostgreSQL double-quoted identifiers so weird table names cannot inject commands.
  const metaTimeout = remainingTimeoutMs(deadlineMs);
  const metaRes = await runReadOnlyPsql(container, INVENTORY_METADATA_ONLY_SQL, metaTimeout, {
    statementTimeoutMs: Math.min(30000, metaTimeout),
    searchPath: 'pg_catalog',
  });
  if (metaRes.exitCode !== 0) {
    const cleaned = sanitizeStderr(metaRes.stderr, getContainerSecrets(container), {
      truncated: metaRes.stderrTruncated,
    });
    throw new Error(`Failed to inspect restored database schema: ${cleaned}`);
  }

  const tables = parseRestoredInventoryMetadataJson(metaRes.stdout);

  const entries: RestoredTableInventoryEntry[] = [];
  for (const t of tables) {
    const countTimeout = remainingTimeoutMs(deadlineMs);
    const countSql = `SELECT pg_catalog.count(*)::bigint FROM ${quotePgIdentifier(t.rawSchema)}.${quotePgIdentifier(t.rawTable)}`;
    const countRes = await runReadOnlyPsql(container, countSql, countTimeout, {
      statementTimeoutMs: Math.min(30000, countTimeout),
      searchPath: 'pg_catalog',
    });
    if (countRes.exitCode !== 0) {
      const cleaned = sanitizeStderr(countRes.stderr, getContainerSecrets(container), {
        truncated: countRes.stderrTruncated,
      });
      throw new Error(`Failed to count rows in ${t.schema}.${t.table}: ${cleaned}`);
    }
    entries.push({
      rawSchema: t.rawSchema,
      rawTable: t.rawTable,
      schema: t.schema,
      table: t.table,
      columnCount: t.columnCount,
      rowCount: parseNonNegativeSafeIntString(countRes.stdout, 'row_count'),
    });
  }

  return entries;
}
