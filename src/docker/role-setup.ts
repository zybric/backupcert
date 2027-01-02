import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { evaluateSqlStdout, validateReadOnlyAssertionSql } from '../assertions.js';
import { AssertionResult, SqlAssertionSpec } from '../types.js';
import {
  EphemeralContainer,
  ExecResult,
  MAX_SET_TIMEOUT_MS,
  PG_DB,
  PG_USER,
  UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE,
  getContainerSecrets,
  remainingTimeoutMs,
  runProcess,
  runReadOnlyPsql,
} from './process.js';
import { sanitizeStderr } from './stderr-redaction.js';

/**
 * Builds hardened `docker exec -i ... psql ... -f -` arguments for superuser setup commands
 * executed against the restored database (disabling event triggers and provisioning the
 * least-privilege read-only assertion role). Enforces `-c role=none`, `-c search_path=pg_catalog`,
 * `-c default_transaction_read_only=off`, `-c statement_timeout=<budget>`, and optional
 * `-c event_triggers=off` so malicious `ALTER DATABASE/ROLE SET role` or
 * `default_transaction_read_only` settings in a restored backup cannot downgrade or DoS
 * superuser setup, while streaming setup SQL (containing the ephemeral role password) over
 * stdin via `-f -` so secrets never appear in host process `argv`.
 */
export function buildSuperuserSetupPsqlArgs(params: {
  containerId: string;
  statementTimeoutMs: number;
  disableEventTriggers: boolean;
}): string[] {
  const effectiveStmtTimeout = Math.min(
    MAX_SET_TIMEOUT_MS,
    Math.max(1000, Math.round(params.statementTimeoutMs)),
  );
  const pgOptionParts = [
    '-c role=none',
    '-c search_path=pg_catalog',
    '-c default_transaction_read_only=off',
    `-c statement_timeout=${effectiveStmtTimeout}`,
  ];
  if (params.disableEventTriggers) {
    pgOptionParts.push('-c event_triggers=off');
  }
  return [
    'exec',
    '-i',
    '-u',
    PG_USER,
    '-e',
    'PGPASSWORD',
    '-e',
    `PGOPTIONS=${pgOptionParts.join(' ')}`,
    params.containerId,
    'psql',
    '-h',
    '127.0.0.1',
    '-U',
    PG_USER,
    '-d',
    PG_DB,
    '-X',
    '-q',
    '-v',
    'ON_ERROR_STOP=1',
    '-f',
    '-',
  ];
}

/**
 * Builds the stdin payload for superuser setup `psql -f -` invocations, prepending explicit
 * `RESET ROLE`, read-write session state, and `pg_catalog` search_path before `sqlCommand`.
 */
export function buildSuperuserSetupPsqlStdin(sqlCommand: string): string {
  return [
    'RESET ROLE;',
    'SET default_transaction_read_only = off;',
    'SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE;',
    'SET search_path = pg_catalog;',
    'RESET ROLE;',
    sqlCommand,
  ].join('\n');
}

/**
 * Builds the superuser SQL script that provisions a least-privilege, zero-membership
 * non-superuser read-only assertion role (`NOINHERIT`, no `pg_read_all_data` or other
 * role grants) with explicit `USAGE`/`SELECT` on all non-system schemas, relations,
 * and sequences, and revokes write/create/temp/large-object/set_config, non-default-PUBLIC
 * `pg_catalog` server-file/admin routines, non-bootstrap `pg_catalog` routines,
 * `SECURITY DEFINER` routines, user-schema routines, and third-party `WITH GRANT OPTION`
 * grants to `PUBLIC` across `datacl`, `nspacl`, `relacl`, `attacl`, and `proacl` (handling
 * cross-schema parameter/return/element type `USAGE` grants cleanly on both success and
 * error paths).
 */
export function buildReadOnlyRoleSetupSql(roUser: string, roPassword: string): string {
  return `
DO $bc_ro$
DECLARE
  s RECORD;
  c RECORD;
  p RECORD;
  g RECORD;
  dep_nsp RECORD;
  had_usage BOOLEAN;
  granted_schemas TEXT[];
  tmp_nsp TEXT;
BEGIN
  RESET ROLE;
  SET LOCAL search_path = pg_catalog;

  EXECUTE pg_catalog.format(
    'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L',
    '${roUser}',
    '${roPassword}'
  );

  EXECUTE pg_catalog.format('ALTER ROLE %I SET default_transaction_read_only = on', '${roUser}');
  EXECUTE pg_catalog.format(
    'ALTER ROLE %I IN DATABASE %I SET default_transaction_read_only = on',
    '${roUser}',
    pg_catalog.current_database()
  );
  EXECUTE pg_catalog.format('ALTER ROLE %I SET standard_conforming_strings = on', '${roUser}');
  EXECUTE pg_catalog.format(
    'ALTER ROLE %I IN DATABASE %I SET standard_conforming_strings = on',
    '${roUser}',
    pg_catalog.current_database()
  );
  EXECUTE pg_catalog.format('ALTER ROLE %I SET role = none', '${roUser}');
  EXECUTE pg_catalog.format(
    'ALTER ROLE %I IN DATABASE %I SET role = none',
    '${roUser}',
    pg_catalog.current_database()
  );

  -- Revoke CREATE/TEMP on current database from PUBLIC directly and via every
  -- third-party grantor recorded in pg_database.datacl, revoking only the exact
  -- whitelisted privileges granted by each grantor.
  EXECUTE pg_catalog.format('REVOKE CREATE, TEMP ON DATABASE %I FROM PUBLIC CASCADE', pg_catalog.current_database());
  FOR g IN
    SELECT
      r.oid AS role_oid,
      r.rolname,
      pg_catalog.string_agg(
        DISTINCT CASE WHEN a.privilege_type = 'TEMP' THEN 'TEMPORARY' ELSE a.privilege_type END,
        ', '
        ORDER BY CASE WHEN a.privilege_type = 'TEMP' THEN 'TEMPORARY' ELSE a.privilege_type END
      ) AS privs
    FROM pg_catalog.pg_database d
    CROSS JOIN LATERAL pg_catalog.aclexplode(d.datacl) a
    JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
    WHERE d.datname = pg_catalog.current_database()
      AND d.datacl IS NOT NULL
      AND a.grantee = 0
      AND a.privilege_type IN ('CREATE', 'TEMPORARY', 'TEMP')
    GROUP BY r.oid, r.rolname
  LOOP
    BEGIN
      EXECUTE pg_catalog.format('SET LOCAL ROLE %I', g.rolname);
      EXECUTE pg_catalog.format('REVOKE %s ON DATABASE %I FROM PUBLIC CASCADE', g.privs, pg_catalog.current_database());
      EXECUTE 'RESET ROLE';
    EXCEPTION WHEN OTHERS THEN
      EXECUTE 'RESET ROLE';
      RAISE;
    END;
  END LOOP;

  EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO %I', pg_catalog.current_database(), '${roUser}');

  -- Grant explicit USAGE/SELECT on all non-system schemas, relations (ordinary/partitioned
  -- tables, views, materialized views, foreign tables), and sequences without granting
  -- pg_read_all_data or any other role membership (blocks SET ROLE privilege escalation).
  FOR s IN
    SELECT oid AS nsp_oid, nspname
    FROM pg_catalog.pg_namespace
    WHERE nspname NOT IN ('pg_catalog', 'information_schema')
      AND nspname NOT LIKE 'pg_toast%'
      AND nspname NOT LIKE 'pg_temp_%'
  LOOP
    -- Revoke schema CREATE from PUBLIC directly and via every third-party grantor in nspacl.
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM PUBLIC CASCADE', s.nspname);
    FOR g IN
      SELECT DISTINCT r.oid AS role_oid, r.rolname
      FROM pg_catalog.pg_namespace n2
      CROSS JOIN LATERAL pg_catalog.aclexplode(n2.nspacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE n2.oid = s.nsp_oid
        AND n2.nspacl IS NOT NULL
        AND a.grantee = 0
        AND a.privilege_type = 'CREATE'
    LOOP
      BEGIN
        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', g.rolname);
        EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM PUBLIC CASCADE', s.nspname);
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        RAISE;
      END;
    END LOOP;

    EXECUTE pg_catalog.format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA %I FROM PUBLIC CASCADE', s.nspname);
    EXECUTE pg_catalog.format('REVOKE USAGE, UPDATE ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC CASCADE', s.nspname);

    -- Loop 1 (pg_class.relacl): Revoke any surviving third-party WITH GRANT OPTION
    -- relation-level grants to PUBLIC, revoking ONLY the exact whitelisted privileges
    -- actually granted by each grantor so non-column privileges (e.g. sequence USAGE,
    -- table DELETE/TRUNCATE/TRIGGER) never push down to system column "tableoid".
    FOR c IN
      SELECT
        cl.oid AS rel_oid,
        cl.relname,
        cl.relkind,
        r.oid AS role_oid,
        r.rolname,
        pg_catalog.string_agg(DISTINCT a.privilege_type, ', ' ORDER BY a.privilege_type) AS privs
      FROM pg_catalog.pg_class cl
      CROSS JOIN LATERAL pg_catalog.aclexplode(cl.relacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE cl.relnamespace = s.nsp_oid
        AND cl.relacl IS NOT NULL
        AND a.grantee = 0
        AND (
          (cl.relkind = 'S' AND a.privilege_type IN ('USAGE', 'UPDATE'))
          OR (
            cl.relkind IN ('r', 'p', 'v', 'm', 'f')
            AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
          )
        )
      GROUP BY cl.oid, cl.relname, cl.relkind, r.oid, r.rolname
    LOOP
      had_usage := pg_catalog.has_schema_privilege(c.role_oid, s.nsp_oid, 'USAGE');
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, c.rolname);
      END IF;
      BEGIN
        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', c.rolname);
        IF c.relkind = 'S' THEN
          EXECUTE pg_catalog.format('REVOKE %s ON SEQUENCE %I.%I FROM PUBLIC CASCADE', c.privs, s.nspname, c.relname);
        ELSE
          EXECUTE pg_catalog.format('REVOKE %s ON TABLE %I.%I FROM PUBLIC CASCADE', c.privs, s.nspname, c.relname);
        END IF;
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        IF NOT had_usage THEN
          EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
        END IF;
        RAISE;
      END;
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
      END IF;
    END LOOP;

    -- Loop 2 (pg_attribute.attacl): Revoke any surviving third-party column-level
    -- WITH GRANT OPTION grants to PUBLIC (INSERT/UPDATE/REFERENCES on non-sequence
    -- relations) at column granularity so grantors lacking table-level privileges
    -- never trigger "permission denied for table ...".
    FOR c IN
      SELECT
        cl.oid AS rel_oid,
        cl.relname,
        r.oid AS role_oid,
        r.rolname,
        a.privilege_type,
        pg_catalog.string_agg(
          DISTINCT pg_catalog.quote_ident(att.attname),
          ', '
          ORDER BY pg_catalog.quote_ident(att.attname)
        ) AS cols
      FROM pg_catalog.pg_class cl
      JOIN pg_catalog.pg_attribute att ON att.attrelid = cl.oid
      CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE cl.relnamespace = s.nsp_oid
        AND cl.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND att.attnum > 0
        AND NOT att.attisdropped
        AND att.attacl IS NOT NULL
        AND a.grantee = 0
        AND a.privilege_type IN ('INSERT', 'UPDATE', 'REFERENCES')
      GROUP BY cl.oid, cl.relname, r.oid, r.rolname, a.privilege_type
    LOOP
      had_usage := pg_catalog.has_schema_privilege(c.role_oid, s.nsp_oid, 'USAGE');
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, c.rolname);
      END IF;
      BEGIN
        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', c.rolname);
        EXECUTE pg_catalog.format('REVOKE %s (%s) ON TABLE %I.%I FROM PUBLIC CASCADE', c.privilege_type, c.cols, s.nspname, c.relname);
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        IF NOT had_usage THEN
          EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
        END IF;
        RAISE;
      END;
      IF NOT had_usage THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', s.nspname, c.rolname);
      END IF;
    END LOOP;

    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, '${roUser}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s.nspname, '${roUser}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', s.nspname, '${roUser}');
  END LOOP;

  -- Revoke EXECUTE from PUBLIC on:
  --  1. Explicit high-risk pg_catalog denylist (large-object write/IO functions & set_config);
  --  2. Any pg_catalog routine in pg_init_privs (privtype = 'i') that does NOT grant EXECUTE
  --     to PUBLIC by default yet currently has PUBLIC EXECUTE (or NULL proacl), covering all
  --     server-file/admin/state-mutating functions (pg_read_file, pg_ls_dir, pg_stat_reset,
  --     pg_reload_conf, etc.) while preserving default-PUBLIC built-ins (length, now, count);
  --  3. Any non-bootstrap routine placed in pg_catalog (oid >= 16384) granting EXECUTE to PUBLIC;
  --  4. All SECURITY DEFINER routines;
  --  5. All functions/procedures/window functions/aggregates in non-system schemas.
  -- Also revoke any surviving third-party WITH GRANT OPTION grants to PUBLIC by acting
  -- as each distinct grantor recorded in pg_proc.proacl, temporarily granting USAGE on the
  -- routine's own schema and all non-system parameter/return/element type schemas, and
  -- unconditionally revoking all temporary USAGE grants on both success and error paths.
  FOR p IN
    SELECT
      pr.oid AS proc_oid,
      n.oid AS nsp_oid,
      n.nspname,
      pr.oid::pg_catalog.regprocedure::text AS sig,
      (
        pr.proargtypes::pg_catalog.oid[]
        || COALESCE(pr.proallargtypes, ARRAY[]::pg_catalog.oid[])
        || ARRAY[pr.prorettype]
      ) AS dep_type_oids
    FROM pg_catalog.pg_proc pr
    JOIN pg_catalog.pg_namespace n ON n.oid = pr.pronamespace
    WHERE pr.prokind IN ('f', 'p', 'w', 'a')
      AND (
        (
          n.nspname = 'pg_catalog'
          AND (
            pr.proname IN (
              'lo_create',
              'lo_creat',
              'lo_from_bytea',
              'lo_open',
              'lo_put',
              'lo_truncate',
              'lo_truncate64',
              'lo_unlink',
              'lowrite',
              'lo_import',
              'lo_export',
              'set_config'
            )
            OR (
              (
                pr.proacl IS NULL
                OR EXISTS (
                  SELECT 1
                  FROM pg_catalog.aclexplode(pr.proacl) a
                  WHERE a.grantee = 0
                    AND a.privilege_type = 'EXECUTE'
                )
              )
              AND (
                pr.oid >= 16384
                OR EXISTS (
                  SELECT 1
                  FROM pg_catalog.pg_init_privs ip
                  WHERE ip.classoid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                    AND ip.objoid = pr.oid
                    AND ip.objsubid = 0
                    AND ip.privtype = 'i'
                    AND NOT EXISTS (
                      SELECT 1
                      FROM pg_catalog.aclexplode(ip.initprivs) ia
                      WHERE ia.grantee = 0
                        AND ia.privilege_type = 'EXECUTE'
                    )
                )
              )
            )
          )
        )
        OR pr.prosecdef = true
        OR (
          n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
        )
      )
  LOOP
    EXECUTE 'REVOKE EXECUTE ON ROUTINE ' || p.sig || ' FROM PUBLIC CASCADE';

    FOR g IN
      SELECT DISTINCT r.oid AS role_oid, r.rolname
      FROM pg_catalog.pg_proc pr2
      CROSS JOIN LATERAL pg_catalog.aclexplode(pr2.proacl) a
      JOIN pg_catalog.pg_roles r ON r.oid = a.grantor
      WHERE pr2.oid = p.proc_oid
        AND pr2.proacl IS NOT NULL
        AND a.grantee = 0
        AND a.privilege_type = 'EXECUTE'
    LOOP
      granted_schemas := ARRAY[]::text[];
      BEGIN
        FOR dep_nsp IN
          SELECT DISTINCT n2.oid AS nsp_oid, n2.nspname
          FROM (
            SELECT p.nsp_oid AS nsp_oid
            UNION
            SELECT t.typnamespace
            FROM pg_catalog.pg_type t
            WHERE t.oid = ANY(p.dep_type_oids)
            UNION
            SELECT t2.typnamespace
            FROM pg_catalog.pg_type t
            JOIN pg_catalog.pg_type t2 ON t2.oid IN (t.typelem, t.typbasetype)
            WHERE t.oid = ANY(p.dep_type_oids)
              AND t2.oid <> 0
          ) deps
          JOIN pg_catalog.pg_namespace n2 ON n2.oid = deps.nsp_oid
          WHERE n2.nspname <> 'pg_catalog'
            AND n2.nspname NOT LIKE 'pg_toast%'
            AND n2.nspname NOT LIKE 'pg_temp_%'
        LOOP
          IF NOT pg_catalog.has_schema_privilege(g.role_oid, dep_nsp.nsp_oid, 'USAGE') THEN
            EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', dep_nsp.nspname, g.rolname);
            granted_schemas := pg_catalog.array_append(granted_schemas, dep_nsp.nspname);
          END IF;
        END LOOP;

        EXECUTE pg_catalog.format('SET LOCAL ROLE %I', g.rolname);
        EXECUTE 'REVOKE EXECUTE ON ROUTINE ' || p.sig || ' FROM PUBLIC CASCADE';
        EXECUTE 'RESET ROLE';
      EXCEPTION WHEN OTHERS THEN
        EXECUTE 'RESET ROLE';
        FOREACH tmp_nsp IN ARRAY granted_schemas LOOP
          EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', tmp_nsp, g.rolname);
        END LOOP;
        RAISE;
      END;
      FOREACH tmp_nsp IN ARRAY granted_schemas LOOP
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', tmp_nsp, g.rolname);
      END LOOP;
    END LOOP;
  END LOOP;
END
$bc_ro$;
`;
}

/**
 * Provisions a least-privilege non-superuser read-only role inside the ephemeral container
 * for executing user-supplied `--assert-sql` queries. First disables any restored event
 * triggers in a separate invocation before the role password is ever passed to PostgreSQL,
 * ensures read-write setup succeeds even on read-only replica dumps
 * (`ALTER DATABASE ... SET default_transaction_read_only = on`) or role-downgraded dumps
 * (`ALTER DATABASE/ROLE ... SET role = '<lowpriv>'`), and revokes write/create/temp/
 * large-object/set_config/non-default-PUBLIC pg_catalog/SECURITY DEFINER/user-function
 * privileges from PUBLIC (including third-party WITH GRANT OPTION grantors).
 */
export async function setupReadOnlyAssertionRole(
  container: EphemeralContainer,
  timeoutMs: number,
): Promise<void> {
  const setupDeadlineMs = performance.now() + timeoutMs;

  // Step 1: Disable all restored event triggers in a separate superuser invocation
  // BEFORE roPassword is ever generated or passed to PostgreSQL, preventing any
  // backup-supplied ddl_command_end/ddl_command_start trigger from stealing credentials
  // via current_query() or escalating the read-only role to SUPERUSER.
  const disableEventTriggersSql = `
DO $bc_evt$
DECLARE
  et RECORD;
BEGIN
  FOR et IN
    SELECT evtname
    FROM pg_catalog.pg_event_trigger
  LOOP
    EXECUTE pg_catalog.format('ALTER EVENT TRIGGER %I DISABLE', et.evtname);
  END LOOP;
END
$bc_evt$;
`;

  const runSuperuserSetupPsql = async (sqlCommand: string): Promise<ExecResult> => {
    const fullStdin = buildSuperuserSetupPsqlStdin(sqlCommand);
    const buildArgs = (disableEventTriggers: boolean, budgetMs: number): string[] =>
      buildSuperuserSetupPsqlArgs({
        containerId: container.containerId,
        statementTimeoutMs: budgetMs,
        disableEventTriggers,
      });

    const tryWithEventTriggersOff = container.supportsEventTriggersGuc !== false;
    const budget1 = remainingTimeoutMs(setupDeadlineMs);
    const res = await runProcess('docker', buildArgs(tryWithEventTriggersOff, budget1), {
      timeoutMs: budget1,
      env: { PGPASSWORD: container.password },
      stdinText: fullStdin,
    });
    if (
      tryWithEventTriggersOff &&
      res.exitCode !== 0 &&
      UNRECOGNIZED_EVENT_TRIGGERS_GUC_RE.test(res.stderr)
    ) {
      container.supportsEventTriggersGuc = false;
      const budget2 = remainingTimeoutMs(setupDeadlineMs);
      return runProcess('docker', buildArgs(false, budget2), {
        timeoutMs: budget2,
        env: { PGPASSWORD: container.password },
        stdinText: fullStdin,
      });
    }
    if (tryWithEventTriggersOff && res.exitCode === 0) {
      container.supportsEventTriggersGuc = true;
    }
    return res;
  };

  const disableTriggersRes = await runSuperuserSetupPsql(disableEventTriggersSql);

  if (disableTriggersRes.exitCode !== 0) {
    const cleaned = sanitizeStderr(disableTriggersRes.stderr, [container.password], {
      truncated: disableTriggersRes.stderrTruncated,
    });
    throw new Error(`Failed to disable restored event triggers prior to role setup: ${cleaned}`);
  }

  const roUser = `backupcert_ro_${crypto.randomBytes(4).toString('hex')}`;
  const roPassword = crypto.randomBytes(24).toString('hex');
  const setupSql = buildReadOnlyRoleSetupSql(roUser, roPassword);

  const res = await runSuperuserSetupPsql(setupSql);

  if (res.exitCode !== 0) {
    const cleaned = sanitizeStderr(res.stderr, [container.password, roPassword], {
      truncated: res.stderrTruncated,
    });
    throw new Error(`Failed to provision least-privilege read-only role: ${cleaned}`);
  }

  container.roUser = roUser;
  container.roPassword = roPassword;
}

export async function runReadOnlySqlAssertion(
  container: EphemeralContainer,
  spec: SqlAssertionSpec,
  timeoutMs: number,
): Promise<AssertionResult> {
  try {
    validateReadOnlyAssertionSql(spec.sql);
    const res = await runReadOnlyPsql(container, spec.sql, timeoutMs, {
      statementTimeoutMs: Math.min(30000, timeoutMs),
      useReadOnlyRole: true,
    });
    if (res.exitCode !== 0) {
      const cleanedErr = sanitizeStderr(res.stderr, getContainerSecrets(container), {
        truncated: res.stderrTruncated,
      });
      return {
        type: 'sql',
        name: spec.name,
        passed: false,
        expected: 'truthy or non-zero first column',
        actual: null,
        detail: `SQL assertion error: ${cleanedErr || `psql exited with code ${res.exitCode}`}`,
      };
    }
    return evaluateSqlStdout(spec, res.stdout);
  } catch (err) {
    return {
      type: 'sql',
      name: spec.name,
      passed: false,
      expected: 'truthy or non-zero first column',
      actual: null,
      detail: `SQL assertion failed: ${(err as Error).message}`,
    };
  }
}
