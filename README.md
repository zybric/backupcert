# BackupCert

**Zero-egress, local-first PostgreSQL backup restore verification CLI with Ed25519-signed compliance evidence.**

BackupCert restores your PostgreSQL backups inside an ephemeral, network-isolated Docker container (`--network none`), validates schema integrity, exact table row counts, custom read-only SQL assertions, and Recovery Time Objective (RTO) targets, destroys the container, and emits tamper-evident **Ed25519-signed** audit evidence (JSON, Markdown, and self-contained printable HTML).

- **Website:** https://backupcert.com
- **Maintained by:** Zybric (support@zybric.com)
- **License:** MIT

---

## Zero-Egress Architecture

BackupCert runs 100% locally with **zero runtime dependencies** and **zero outbound network traffic** (no telemetry, no update checks, no cloud uploads). Your backup data never leaves your machine or CI runner.

```text
+-----------------------------------------------------------------------------+
| Local Host / CI Runner (Zero Outbound Egress)                               |
|                                                                             |
|  1. backup.dump/.tar/.sql/.sql.gz --> SHA-256 & Magic-Byte Format Detection |
|  2. Ephemeral Docker Container (postgres:16-alpine, --network none)         |
|       |-- pg_restore / psql (streamed via stdin / docker cp, shell: false)  |
|       |-- Structural inventory (schemas, tables, columns, exact COUNT(*))   |
|       |-- Row assertions (--assert-rows) & READ ONLY SQL (--assert-sql)     |
|       +-- Exact RTO measurement & target check (--rto-target-seconds)       |
|  3. Guaranteed Container Destruction (try/finally + SIGINT/SIGTERM cleanup) |
|  4. Canonical JSON + Ed25519 Signature --> Signed Evidence Bundle           |
|       |-- backupcert-report.json  (cryptographically signed envelope)       |
|       |-- backupcert-report.md    (auditor-ready Markdown summary)          |
|       +-- backupcert-report.html  (self-contained printable PDF report)     |
+-----------------------------------------------------------------------------+
```

---

## Prerequisites

- **Node.js `>= 20`**
- **Docker** daemon running locally (for `backupcert verify`)

---

## Quickstart

### 1. Generate a long-lived Ed25519 signing keypair (recommended for CI & auditors)

```bash
npx --yes github:zybric/backupcert keygen --out-dir ./keys --name prod-audit
```

This creates:
- `./keys/prod-audit.key` (PKCS#8 PEM, file mode `0600` — keep secret)
- `./keys/prod-audit.pub` (SPKI PEM, file mode `0644` — share with auditors)

### 2. Run a zero-egress restore verification drill

```bash
npx --yes github:zybric/backupcert verify ./nightly.dump \
  --pg-image postgres:16-alpine \
  --label prod-rds-primary \
  --assert-rows "public.users>=100" \
  --assert-rows "billing.invoices>=1" \
  --assert-sql "has_admin=SELECT count(*) > 0 FROM public.users WHERE role = 'admin'" \
  --rto-target-seconds 120 \
  --key ./keys/prod-audit.key \
  --out-dir ./backupcert-evidence
```

Compatible with `pg_dump` backups from **AWS RDS**, **Supabase**, **Neon**, and self-hosted PostgreSQL:
- `.dump` (PostgreSQL custom format — `PGDMP` magic bytes)
- `.tar` (PostgreSQL tar format)
- `.sql` (plain SQL)
- `.sql.gz` (gzipped plain SQL — decompressed safely in-process via `node:zlib`)

### 3. Verify evidence offline (no Docker or network required)

```bash
npx --yes github:zybric/backupcert verify-sig ./backupcert-evidence/backupcert-report.json \
  --pubkey ./keys/prod-audit.pub
```

### Alternative: Build from source (air-gapped / local checkout)

If you prefer a pinned local checkout instead of `npx --yes github:zybric/backupcert`:

```bash
git clone https://github.com/zybric/backupcert.git
cd backupcert
npm ci && npm run build
node dist/cli.js --version
```

You can then invoke `node dist/cli.js keygen`, `node dist/cli.js verify`, and `node dist/cli.js verify-sig` directly.

---

## CLI Reference

### `backupcert keygen`

```text
backupcert keygen [--out-dir <dir>] [--name <prefix>] [--force]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--out-dir <dir>` | `.` | Directory where `<prefix>.key` and `<prefix>.pub` are written |
| `--name <prefix>` | `backupcert` | Safe filename prefix (no path separators) |
| `--force` | `false` | Overwrite existing key files |

Private keys are written with mode `0600` and are never printed to stdout or stderr.

---

### `backupcert verify <backup-file>`

```text
backupcert verify <backup-file> \
  [--pg-image <image>] \
  [--format <auto|custom|tar|plain|plain-gz>] \
  [--assert-rows <spec>] \
  [--assert-sql <name=sql>] \
  [--rto-target-seconds <seconds>] \
  [--key <path>] \
  [--out-dir <dir>] \
  [--frameworks <csv>] \
  [--label <string>] \
  [--timeout <seconds>] \
  [--json] \
  [--keep-container]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--pg-image <image>` | `postgres:16-alpine` | PostgreSQL Docker image used for the isolated restore |
| `--format <mode>` | `auto` | Backup format: `auto`, `custom`, `tar`, `plain`, or `plain-gz` |
| `--assert-rows <spec>` | *(none)* | Repeatable row count check: `[schema.]table(>=|==|>|<=|<)count` (default schema: `public`) |
| `--assert-sql <name=sql>` | *(none)* | Repeatable custom SQL check executed in a `READ ONLY` transaction with statement timeout |
| `--rto-target-seconds <seconds>` | *(none)* | Optional maximum allowed total RTO in seconds (`> 0`). If measured `rtoMs > rtoTargetMs`, drill fails with exit code `1` while still emitting a signed failure report |
| `--key <path>` | *(ephemeral)* | Path to Ed25519 private key PEM. If omitted, an ephemeral Ed25519 keypair is generated, `backupcert.pub` is written to `--out-dir`, and `signing.keyMode` is set to `"ephemeral"` |
| `--out-dir <dir>` | `./backupcert-evidence` | Output directory for `backupcert-report.json`, `backupcert-report.md`, and `backupcert-report.html` |
| `--frameworks <csv>` | `SOC2-A1.2,ISO27001-8.13,DORA-Art12` | Comma-separated compliance control tags recorded in the evidence bundle |
| `--label <string>` | *(none)* | Optional environment or database identifier (e.g. `prod-rds-primary`) |
| `--timeout <seconds>` | `300` | Overall timeout in seconds for boot, restore, and verification |
| `--json` | `false` | Emit compact machine-readable summary JSON to stdout |
| `--keep-container` | `false` | Debug only: keep the ephemeral PostgreSQL container after the run |

#### Custom SQL Assertion Contract (`--assert-sql`)

Every `--assert-sql <name=sql>` query runs inside a dedicated least-privilege non-superuser PostgreSQL role (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION`) with write, `CREATE`, and `TEMP` privileges revoked, `PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=..."`, and `psql -c` execution (preventing `psql` backslash meta-commands like `\!`). Any write statement (`INSERT`, `UPDATE`, `DELETE`, `DDL`), `COPY ... TO PROGRAM`, or read-only bypass attempt is rejected by PostgreSQL and fails the assertion.

An assertion **passes** when:
1. The query succeeds without SQL error or timeout.
2. At least one row is returned.
3. The first column of the first row is **truthy / non-zero** (e.g., `t`, `true`, `1`, `42`, or a non-empty non-falsy scalar). Empty/NULL, `f`, `false`, `0`, `0.0`, `no`, `off`, `null`, or 0 returned rows **fail** the assertion.

#### Exit Codes (`verify`)

| Code | Meaning |
| --- | --- |
| `0` | Restore succeeded, all assertions passed, and RTO is within `--rto-target-seconds` (if set) |
| `1` | Restore failed, any assertion failed, or measured RTO exceeded `--rto-target-seconds` (signed failure report is still emitted) |
| `2` | Invalid CLI arguments, missing backup/key file, or Docker daemon unavailable |

---

### `backupcert verify-sig <report.json>`

```text
backupcert verify-sig <report.json> [--pubkey <path>] [--json]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--pubkey <path>` | *(none)* | Trusted Ed25519 public key PEM to pin verification against (recommended for audits) |
| `--json` | `false` | Emit compact machine-readable verification result JSON to stdout |

If `--pubkey` is omitted, BackupCert verifies against the embedded `signature.publicKeyPem` and prints a warning advising you to pass `--pubkey <file>` to pin a trusted signing key.

#### Exit Codes (`verify-sig`)

| Code | Meaning |
| --- | --- |
| `0` | Canonical payload digest and Ed25519 signature are valid (and match `--pubkey` if provided) |
| `1` | Report payload was tampered with, signature is invalid, or embedded public key does not match `--pubkey` |
| `2` | Report file or public key file is unreadable or malformed |

---

## Compliance Mapping

BackupCert evidence bundles map directly to recurring restore-testing controls:

| Framework Tag | Control Reference | How BackupCert Satisfies It |
| --- | --- | --- |
| `SOC2-A1.2` | SOC 2 Availability Criterion A1.2 | Proves backups are restorable in an isolated environment, captures exact RTO vs. target, and produces signed drill evidence |
| `ISO27001-8.13` | ISO/IEC 27001:2022 Annex A 8.13 | Automates periodic restore testing with cryptographic integrity digests (SHA-256) and structural table/row verification |
| `DORA-Art12` | EU DORA Article 12 | Documents repeatable ICT backup restoration drills, measured recovery time (`timing.rtoMs`), and tamper-evident audit trails |

---

## Running via Docker

Build or run the multi-stage Node 22 Alpine container with the host Docker socket mounted:

```bash
docker build -t backupcert .

docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD":/work \
  -w /work \
  backupcert verify ./nightly.dump --out-dir ./backupcert-evidence
```

---

## GitHub Actions Integration

See [`examples/github-actions/postgres-restore-drill.yml`](examples/github-actions/postgres-restore-drill.yml) for a ready-to-copy scheduled restore verification workflow that pulls signing keys from GitHub Secrets, runs `backupcert verify`, verifies the signature offline with `backupcert verify-sig`, and archives the signed evidence bundle as a workflow artifact.

---

## Offline Verification Specification

`backupcert-report.json` uses schema version `1.0.0`:

```json
{
  "schemaVersion": "1.0.0",
  "report": {
    "timing": {
      "bootDurationMs": 1240,
      "restoreDurationMs": 410,
      "verificationDurationMs": 95,
      "rtoMs": 1745,
      "rtoTargetMs": 120000,
      "rtoWithinTarget": true
    }
  },
  "signature": {
    "algorithm": "Ed25519",
    "keyMode": "provided",
    "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...",
    "publicKeyFingerprintSha256": "<64-char hex>",
    "payloadSha256": "<64-char hex>",
    "valueBase64": "<88-char base64>"
  }
}
```

To verify independently in any language:
1. Recursively serialize the `report` object as compact JSON with object keys sorted lexicographically by UTF-16 code units and no insignificant whitespace.
2. Compute `SHA-256(utf8Bytes(canonicalJson))` and confirm it equals `signature.payloadSha256`.
3. Verify the raw 64-byte Ed25519 signature (`base64Decode(signature.valueBase64)`) over `utf8Bytes(canonicalJson)` using your pinned trusted Ed25519 public key (confirming it matches `signature.publicKeyPem`).

---

## Security Model

- **Zero Egress:** BackupCert has zero runtime npm dependencies and makes zero outbound network requests. Restored PostgreSQL containers run with `--network none`.
- **No Raw Data Exposure:** Reports contain only structural metadata (schema names, table names, column counts, exact row counts), assertion pass/fail + scalar results, timing metrics, file SHA-256 digests, and cryptographic signatures. Raw table rows are never written to reports, and PostgreSQL diagnostic stderr lines (`DETAIL`, `CONTEXT: COPY`, `LINE`, `STATEMENT`, `Command was`) are automatically redacted before inclusion in error summaries.
- **No Shell Interpolation:** All Docker and PostgreSQL invocations use `execFile` / `spawn` with explicit argument arrays (`shell: false`). Row assertion identifiers are validated against strict PostgreSQL identifier regexes.
- **Guaranteed Teardown:** Ephemeral containers are always destroyed in `try / finally` blocks and `SIGINT` / `SIGTERM` handlers (unless `--keep-container` is explicitly passed for debugging), and `environment.containerDestroyed` is verified via `docker inspect` before signing the report.
- **Self-Contained Printable HTML:** `backupcert-report.html` contains zero external URLs, scripts, fonts, or stylesheets and is styled with `@media print` for offline PDF archiving.

---

## Support

- Documentation & updates: https://backupcert.com
- Security & support: support@zybric.com
- Copyright (c) 2026 Zybric — Licensed under the [MIT License](LICENSE).
