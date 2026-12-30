# Security Policy

## Supported Versions

Security updates are provided for the latest release line on the `main` branch.

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |
| Earlier releases / unpinned snapshots | No |

## Reporting a Vulnerability

If you discover a security vulnerability in **BackupCert**, please report it privately so we can investigate and address it before public disclosure.

- **Email:** `support@backupcert.com`
- **Subject prefix:** `[SECURITY] BackupCert:`

Please **do not** open a public GitHub issue or pull request for an undisclosed security vulnerability.

### What to Include

To help us reproduce and resolve the issue quickly, please include:

1. Affected version or commit SHA.
2. A clear description of the vulnerability and its security impact (for example, signature verification bypass, container escape/egress, stderr PII/secret leakage, or terminal injection).
3. Minimal reproduction steps or a proof-of-concept script.
4. Any suggested remediation or mitigation, if available.

### Response & Disclosure Process

- We aim to acknowledge receipt of vulnerability reports within **48 hours**.
- We will investigate, confirm severity, and keep you updated on remediation progress.
- Once a fix is released, we will coordinate public disclosure and credit reporters who wish to be acknowledged.

## Security Architecture Summary

BackupCert is designed around zero-egress, local-first verification:

- Zero runtime npm dependencies and zero outbound network traffic.
- Ephemeral PostgreSQL restore containers enforced with `--network none`, `--security-opt=no-new-privileges:true`, `--cap-drop=ALL`, `--pids-limit 256`, and `--memory 1g`.
- Subprocess execution strictly with `shell: false`.
- Plain SQL / `.sql.gz` restores fail closed unless the target `--pg-image` `psql` enforces native `\restrict` meta-command locking (CVE-2025-8714: PostgreSQL `13.22+`, `14.19+`, `15.14+`, `16.10+`, `17.6+`, or `18+`), with custom/tar dumps (`-Fc` / `-Ft`) restored via `pg_restore`.
- Fail-closed redaction of PostgreSQL stderr diagnostics and secrets before writing reports.
- Offline Ed25519 signature verification over canonicalized report JSON (`backupcert verify-sig`).

### Sandbox Image & Privilege Isolation (CVE-2026-136270)

- **Alpine/musl Default Images:** BackupCert defaults to `postgres:16-alpine` for ephemeral restore containers and uses `node:22-alpine` for its own Docker image. Because Alpine uses musl libc rather than glibc, the default runtime is unaffected by **CVE-2026-136270** (glibc local privilege escalation via `OUTPUT_CHARSET=UTF-7` + `LANGUAGE` targeting setuid binaries such as `su`).
- **Custom Debian/glibc Images (`--pg-image`):** Official Debian-based `postgres` and `postgis` images include glibc and locales by default. When a non-Alpine image is required, use an image built with glibc patched on or after **2026-12-08**. BackupCert prints a non-breaking security warning on stderr whenever `--pg-image` does not use an Alpine/musl tag.
- **Mandatory Container Privilege & Environment Containment:** Every sandbox container unconditionally runs with `--security-opt=no-new-privileges:true` (preventing setuid escalation such as `su` even when running custom glibc images), `--cap-drop=ALL` (retaining only minimal entrypoint capabilities needed to drop privileges to `postgres`), `--network none`, and non-root `docker exec -u postgres`. `OUTPUT_CHARSET` and `LANGUAGE` are stripped from spawned Docker subprocess environments and are never forwarded into containers.
- **`COPY ... TO PROGRAM` Isolation:** Custom `--assert-sql` queries are blocked from executing `COPY ... TO PROGRAM` or `psql` backslash meta-commands via strict lexical validation, `-c` execution (never stdin), `READ ONLY` transactions, and a dedicated least-privilege non-superuser role. During backup restoration, any OS-level execution by PostgreSQL runs as the unprivileged `postgres` user confined by `no-new-privileges`, dropped capabilities, resource limits, and `--network none`.
