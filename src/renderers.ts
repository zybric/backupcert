import { stripUnsafeControlAndBidi } from './sanitize.js';
import { SignedReportEnvelope } from './types.js';

export { stripUnsafeControlAndBidi };

const FRAMEWORK_DESCRIPTIONS = new Map<string, string>([
  ['SOC2-A1.3', 'SOC 2 Availability Criterion A1.3 — Recovery plan testing and restore verification'],
  [
    'SOC2-A1.2',
    'SOC 2 Availability Criterion A1.2 — Environmental protections, software, data backup processes, and recovery infrastructure',
  ],
  ['ISO27001-8.13', 'ISO/IEC 27001:2022 Annex A 8.13 — Information backup & periodic restore testing'],
  [
    'DORA-Art12',
    'EU DORA Article 12(1)–(3) — ICT backup restoration and recovery procedure testing evidence (distinct from Art. 12(4) physical/geographical separation)',
  ],
  [
    'HIPAA-164.308',
    'HIPAA Security Rule 45 CFR § 164.308(a)(7)(ii)(D) — Contingency plan testing and revision procedures',
  ],
  [
    'PCI-DSS-12.10',
    'PCI DSS v4.0.1 Requirement 12.10 (12.10.1 / 12.10.2) — Incident response and periodic recovery verification',
  ],
]);

export function escapeHtml(input: string): string {
  return stripUnsafeControlAndBidi(input, { preserveNewlines: true })
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function longestBacktickRun(input: string): number {
  let maxRun = 0;
  let current = 0;
  for (let i = 0; i < input.length; i++) {
    if (input.charCodeAt(i) === 0x60) {
      current++;
      if (current > maxRun) {
        maxRun = current;
      }
    } else {
      current = 0;
    }
  }
  return maxRun;
}

/**
 * Formats an arbitrary string as a CommonMark-safe inline code span.
 * Uses a backtick delimiter strictly longer than any contiguous backtick run
 * in the content, adds single space padding per CommonMark 6.1 when needed,
 * flattens newlines for single-line contexts, and escapes pipes inside GFM tables.
 */
export function formatMarkdownInlineCode(
  input: string,
  options?: { inTableCell?: boolean },
): string {
  let normalized = stripUnsafeControlAndBidi(input, { preserveNewlines: true }).replace(
    /[\n\t]/g,
    ' ',
  );
  if (options?.inTableCell) {
    normalized = normalized.replace(/(\\*)\|/g, '$1$1\\|');
  }
  if (normalized.length === 0) {
    return '_(empty)_';
  }
  const fence = '`'.repeat(longestBacktickRun(normalized) + 1);
  const needsPadding =
    normalized.startsWith('`') ||
    normalized.endsWith('`') ||
    (normalized.startsWith(' ') && normalized.endsWith(' ') && normalized.trim().length > 0);
  return needsPadding ? `${fence} ${normalized} ${fence}` : `${fence}${normalized}${fence}`;
}

/**
 * Formats multiline content as a CommonMark-safe fenced code block using a
 * dynamic fence length strictly greater than any contiguous backtick run in
 * the content, preventing code-fence breakout and Markdown/HTML injection.
 */
export function formatMarkdownCodeBlock(content: string, info = 'text'): string {
  const normalized = stripUnsafeControlAndBidi(content, { preserveNewlines: true });
  const safeInfo = stripUnsafeControlAndBidi(info).replace(/[^a-zA-Z0-9_+-]/g, '');
  const fenceLen = Math.max(3, longestBacktickRun(normalized) + 1);
  const fence = '`'.repeat(fenceLen);
  return `${fence}${safeInfo}\n${normalized}\n${fence}`;
}

/**
 * Escapes Markdown and raw HTML metacharacters for non-code single-line text
 * cells so injected payloads cannot render images, links, headings, or HTML.
 */
export function escapeMarkdownText(input: string): string {
  return stripUnsafeControlAndBidi(input, { preserveNewlines: true })
    .replace(/[\n\t]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/!/g, '\\!')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .replace(/\*/g, '\\*')
    .replace(/_/g, '\\_')
    .replace(/~/g, '\\~')
    .replace(/#/g, '\\#');
}

function formatDuration(ms: number): string {
  if (ms < 1000) {
    return `${ms} ms`;
  }
  return `${(ms / 1000).toFixed(2)} s (${ms} ms)`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KiB (${bytes} B)`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB (${bytes} B)`;
}

function formatRestoreCommandSummary(restore: SignedReportEnvelope['report']['restore']): string | null {
  if (!restore.tool) {
    return null;
  }
  const flags = restore.flags && restore.flags.length > 0 ? ` ${restore.flags.join(' ')}` : '';
  return `${restore.tool}${flags}`;
}

function resolveEmptyTableCount(inventory: SignedReportEnvelope['report']['inventory']): number {
  if (typeof inventory.emptyTableCount === 'number') {
    return inventory.emptyTableCount;
  }
  return inventory.tables.filter((t) => t.rowCount === 0).length;
}

export function renderMarkdownReport(envelope: SignedReportEnvelope): string {
  const { report, signature } = envelope;
  const lines: string[] = [];

  lines.push('# BackupCert Restore Verification Report');
  lines.push('');
  lines.push(`- **Status:** ${formatMarkdownInlineCode(report.status)}`);
  lines.push(`- **Drill ID:** ${formatMarkdownInlineCode(report.drillId)}`);
  lines.push(`- **Timestamp (UTC):** ${formatMarkdownInlineCode(report.timestampUtc)}`);
  if (report.label) {
    lines.push(`- **Environment Label:** ${formatMarkdownInlineCode(report.label)}`);
  }
  lines.push(
    `- **Tool:** ${formatMarkdownInlineCode(`${report.tool.name} v${report.tool.version}`)} (Schema ${formatMarkdownInlineCode(envelope.schemaVersion)})`,
  );
  lines.push('');

  lines.push('## Compliance Controls');
  lines.push('');
  lines.push('| Framework Tag | Control Reference |');
  lines.push('| --- | --- |');
  for (const fw of report.frameworks) {
    const desc = FRAMEWORK_DESCRIPTIONS.get(fw) ?? 'Custom compliance control mapping';
    lines.push(
      `| ${formatMarkdownInlineCode(fw, { inTableCell: true })} | ${escapeMarkdownText(desc)} |`,
    );
  }
  lines.push('');

  lines.push('## Recovery Time Objective (RTO) & Timing');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Container Boot & Postgres Ready | ${formatDuration(report.timing.bootDurationMs)} |`);
  lines.push(`| Backup Restore Duration | ${formatDuration(report.timing.restoreDurationMs)} |`);
  lines.push(`| Schema & Assertions Verification | ${formatDuration(report.timing.verificationDurationMs)} |`);
  lines.push(`| **Total Measured RTO** | **${formatDuration(report.timing.rtoMs)}** |`);
  if (report.timing.rtoTargetMs !== null) {
    const targetStatus = report.timing.rtoWithinTarget ? 'PASS (Within Target)' : 'FAIL (Exceeded Target)';
    lines.push(`| RTO Target Threshold | ${formatDuration(report.timing.rtoTargetMs)} |`);
    lines.push(`| RTO Target Compliance | **${targetStatus}** |`);
  } else {
    lines.push('| RTO Target Threshold | Not configured |');
  }
  lines.push('');

  lines.push('## Backup Artifact & Isolated Environment');
  lines.push('');
  lines.push('| Property | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Backup File | ${formatMarkdownInlineCode(report.backup.fileName, { inTableCell: true })} |`);
  lines.push(`| File Size | ${formatBytes(report.backup.sizeBytes)} |`);
  lines.push(`| File SHA-256 | ${formatMarkdownInlineCode(report.backup.sha256, { inTableCell: true })} |`);
  lines.push(
    `| Detected Format | ${formatMarkdownInlineCode(report.backup.detectedFormat, { inTableCell: true })} |`,
  );
  lines.push(
    `| Restore Format Used | ${formatMarkdownInlineCode(report.backup.formatUsed, { inTableCell: true })} |`,
  );
  lines.push(
    `| PostgreSQL Image | ${formatMarkdownInlineCode(report.environment.pgImage, { inTableCell: true })} |`,
  );
  lines.push(
    `| PostgreSQL Version | ${report.environment.postgresVersion ? formatMarkdownInlineCode(report.environment.postgresVersion, { inTableCell: true }) : '_Unavailable_'} |`,
  );
  lines.push(
    `| Docker Network Isolation | ${formatMarkdownInlineCode(`--network ${report.environment.networkMode}`, { inTableCell: true })} (zero egress) |`,
  );
  lines.push(
    `| Ephemeral Container Destroyed | \`${report.environment.containerDestroyed ? 'true' : 'false'}\` |`,
  );
  const restoreCmdSummary = formatRestoreCommandSummary(report.restore);
  lines.push(
    `| Restore Tool & Enforced Flags | ${restoreCmdSummary ? formatMarkdownInlineCode(restoreCmdSummary, { inTableCell: true }) : '_Not recorded_'} |`,
  );
  if (typeof report.restore.exitOnError === 'boolean') {
    lines.push(
      `| Strict Error Stop | \`exitOnError=${report.restore.exitOnError ? 'true' : 'false'}\` |`,
    );
  }
  if (
    typeof report.restore.noOwner === 'boolean' &&
    typeof report.restore.noPrivileges === 'boolean'
  ) {
    lines.push(
      `| Ownership & Privilege Isolation | \`noOwner=${report.restore.noOwner ? 'true' : 'false'}, noPrivileges=${report.restore.noPrivileges ? 'true' : 'false'}\` |`,
    );
  }
  lines.push(
    `| Restore Outcome | \`${report.restore.success ? 'SUCCESS' : 'FAILED'}\` (exit code ${formatMarkdownInlineCode(String(report.restore.exitCode ?? 'n/a'), { inTableCell: true })}) |`,
  );
  lines.push('');

  if (report.restore.errorSummary) {
    lines.push('### Restore Error Summary');
    lines.push('');
    lines.push(formatMarkdownCodeBlock(report.restore.errorSummary, 'text'));
    lines.push('');
  }

  if (report.restore.diagnostics && report.restore.diagnostics.length > 0) {
    lines.push('### Restore Failure Diagnostics (Zero-PII)');
    lines.push('');
    lines.push('| Diagnostic Code | Remediation Guidance |');
    lines.push('| --- | --- |');
    for (const diag of report.restore.diagnostics) {
      lines.push(
        `| ${formatMarkdownInlineCode(diag.code, { inTableCell: true })} | ${escapeMarkdownText(diag.hint)} |`,
      );
    }
    lines.push('');
  }

  const emptyTableCount = resolveEmptyTableCount(report.inventory);
  lines.push('## Database Structural Inventory');
  lines.push('');
  lines.push(
    `Verified **${escapeMarkdownText(String(report.inventory.schemaCount))}** schema(s), **${escapeMarkdownText(String(report.inventory.tableCount))}** table(s) (**${escapeMarkdownText(String(emptyTableCount))}** empty), and **${escapeMarkdownText(String(report.inventory.totalRows))}** total row(s). _No raw row contents are captured or stored._`,
  );
  lines.push('');
  if (report.inventory.tables.length > 0) {
    lines.push('| Schema | Table | Columns | Exact Row Count |');
    lines.push('| --- | --- | ---: | ---: |');
    for (const t of report.inventory.tables) {
      lines.push(
        `| ${formatMarkdownInlineCode(t.schema, { inTableCell: true })} | ${formatMarkdownInlineCode(t.table, { inTableCell: true })} | ${escapeMarkdownText(String(t.columnCount))} | ${escapeMarkdownText(String(t.rowCount))} |`,
      );
    }
  } else {
    lines.push('_No user tables discovered._');
  }
  lines.push('');

  if (report.inventory.extensions !== undefined) {
    lines.push('### Restored PostgreSQL Extensions');
    lines.push('');
    if (report.inventory.extensions.length > 0) {
      lines.push('| Extension | Version | Schema |');
      lines.push('| --- | --- | --- |');
      for (const ext of report.inventory.extensions) {
        const versionCell = ext.version
          ? formatMarkdownInlineCode(ext.version, { inTableCell: true })
          : '_n/a_';
        const schemaCell = ext.schema
          ? formatMarkdownInlineCode(ext.schema, { inTableCell: true })
          : '_n/a_';
        lines.push(
          `| ${formatMarkdownInlineCode(ext.name, { inTableCell: true })} | ${versionCell} | ${schemaCell} |`,
        );
      }
    } else {
      lines.push('_No PostgreSQL extensions reported._');
    }
    lines.push('');
  }

  lines.push('## Verification Assertions');
  lines.push('');
  if (report.assertions.length > 0) {
    lines.push('| Type | Name | Result | Expected | Actual | Detail |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const a of report.assertions) {
      const actualStr = a.actual === null ? 'n/a' : String(a.actual);
      lines.push(
        `| ${formatMarkdownInlineCode(a.type, { inTableCell: true })} | ${formatMarkdownInlineCode(a.name, { inTableCell: true })} | **${a.passed ? 'PASS' : 'FAIL'}** | ${formatMarkdownInlineCode(a.expected, { inTableCell: true })} | ${formatMarkdownInlineCode(actualStr, { inTableCell: true })} | ${escapeMarkdownText(a.detail)} |`,
      );
    }
  } else {
    lines.push('_No custom row, SQL, or RTO threshold assertions were configured for this drill._');
  }
  lines.push('');

  lines.push('## Cryptographic Signature & Offline Verification');
  lines.push('');
  lines.push(
    '> **Signing Scope:** Only `backupcert-report.json` is cryptographically signed with Ed25519. This Markdown report and `backupcert-report.html` are derived human-readable views of that JSON and are not independently signed. Always verify `backupcert-report.json` as the authoritative audit record.',
  );
  lines.push('');
  lines.push('| Field | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Algorithm | ${formatMarkdownInlineCode(signature.algorithm, { inTableCell: true })} |`);
  lines.push(`| Key Mode | ${formatMarkdownInlineCode(signature.keyMode, { inTableCell: true })} |`);
  lines.push(
    `| Public Key Fingerprint (SHA-256) | ${formatMarkdownInlineCode(signature.publicKeyFingerprintSha256, { inTableCell: true })} |`,
  );
  lines.push(
    `| Canonical Payload SHA-256 | ${formatMarkdownInlineCode(signature.payloadSha256, { inTableCell: true })} |`,
  );
  lines.push(`| Signature (Base64) | ${formatMarkdownInlineCode(signature.valueBase64, { inTableCell: true })} |`);
  lines.push('');
  lines.push('Verify the authoritative JSON report offline without network access:');
  lines.push('');
  lines.push('```bash');
  lines.push('backupcert verify-sig backupcert-report.json --pubkey backupcert.pub');
  lines.push('```');
  lines.push('');
  lines.push('---');
  lines.push(
    'Generated by **BackupCert** (https://backupcert.com) — Zero-egress PostgreSQL restore verification by Zybric (support@backupcert.com).',
  );
  lines.push('');

  return lines.join('\n');
}

/**
 * Generates a 100% self-contained printable HTML certificate with zero external URLs,
 * scripts, stylesheets, or remote fonts.
 */
export function renderHtmlReport(envelope: SignedReportEnvelope): string {
  const { report, signature } = envelope;
  const isPass = report.status === 'PASS';
  const passedAssertions = report.assertions.filter((a) => a.passed).length;
  const totalAssertions = report.assertions.length;

  const frameworkBadges = report.frameworks
    .map((fw) => `<span class="chip">${escapeHtml(fw)}</span>`)
    .join('');

  const rtoTargetDisplay =
    report.timing.rtoTargetMs !== null
      ? `${escapeHtml(formatDuration(report.timing.rtoTargetMs))} (${report.timing.rtoWithinTarget ? 'WITHIN TARGET' : 'EXCEEDED'})`
      : 'Not configured';

  const rtoStatusBadge =
    report.timing.rtoTargetMs !== null
      ? report.timing.rtoWithinTarget
        ? '<span class="pill pill-pass">WITHIN TARGET</span>'
        : '<span class="pill pill-fail">EXCEEDED</span>'
      : '<span class="pill pill-muted">NOT SET</span>';

  const tableRowsHtml =
    report.inventory.tables.length > 0
      ? report.inventory.tables
          .map(
            (t) =>
              `<tr><td><code>${escapeHtml(t.schema)}</code></td><td><code>${escapeHtml(t.table)}</code></td><td class="num">${escapeHtml(String(t.columnCount))}</td><td class="num">${escapeHtml(String(t.rowCount))}</td></tr>`,
          )
          .join('\n')
      : '<tr><td colspan="4" class="muted">No user tables discovered.</td></tr>';

  const assertionRowsHtml =
    report.assertions.length > 0
      ? report.assertions
          .map(
            (a) =>
              `<tr>
                <td><code>${escapeHtml(a.type)}</code></td>
                <td><code>${escapeHtml(a.name)}</code></td>
                <td><span class="pill ${a.passed ? 'pill-pass' : 'pill-fail'}">${a.passed ? 'PASS' : 'FAIL'}</span></td>
                <td>${escapeHtml(a.expected)}</td>
                <td><code>${escapeHtml(a.actual === null ? 'n/a' : String(a.actual))}</code></td>
                <td>${escapeHtml(a.detail)}</td>
              </tr>`,
          )
          .join('\n')
      : '<tr><td colspan="6" class="muted">No custom assertions configured for this drill.</td></tr>';

  const emptyTableCount = resolveEmptyTableCount(report.inventory);
  const restoreCmdSummary = formatRestoreCommandSummary(report.restore);

  const errorBlockHtml = report.restore.errorSummary
    ? `<section class="card error-box">
        <h2>Restore Error Summary</h2>
        <pre class="mono-block">${escapeHtml(report.restore.errorSummary)}</pre>
      </section>`
    : '';

  const diagnosticsBlockHtml =
    report.restore.diagnostics && report.restore.diagnostics.length > 0
      ? `<section class="card error-box">
          <h2>Restore Failure Diagnostics (Zero-PII)</h2>
          <table>
            <thead>
              <tr><th>Diagnostic Code</th><th>Remediation Guidance</th></tr>
            </thead>
            <tbody>
              ${report.restore.diagnostics
                .map(
                  (d) =>
                    `<tr><td><code>${escapeHtml(d.code)}</code></td><td>${escapeHtml(d.hint)}</td></tr>`,
                )
                .join('\n')}
            </tbody>
          </table>
        </section>`
      : '';

  const extensionsSectionHtml =
    report.inventory.extensions !== undefined
      ? `<section class="card">
          <h2>Restored PostgreSQL Extensions (Metadata Only)</h2>
          <p class="muted" style="margin:0 0 8px;">Installed extensions captured from <code>pg_catalog.pg_extension</code> post-restore.</p>
          <table>
            <thead>
              <tr><th>Extension</th><th>Version</th><th>Schema</th></tr>
            </thead>
            <tbody>
              ${
                report.inventory.extensions.length > 0
                  ? report.inventory.extensions
                      .map(
                        (ext) =>
                          `<tr><td><code>${escapeHtml(ext.name)}</code></td><td><code>${escapeHtml(ext.version || 'n/a')}</code></td><td><code>${escapeHtml(ext.schema ?? 'n/a')}</code></td></tr>`,
                      )
                      .join('\n')
                  : '<tr><td colspan="3" class="muted">No PostgreSQL extensions reported.</td></tr>'
              }
            </tbody>
          </table>
        </section>`
      : '';

  const restoreProvenanceRowsHtml = [
    `<tr><th>Restore Tool &amp; Enforced Flags</th><td><code>${escapeHtml(restoreCmdSummary ?? 'Not recorded')}</code></td></tr>`,
    ...(typeof report.restore.exitOnError === 'boolean'
      ? [
          `<tr><th>Strict Error Stop</th><td><code>exitOnError=${report.restore.exitOnError ? 'true' : 'false'}</code></td></tr>`,
        ]
      : []),
    ...(typeof report.restore.noOwner === 'boolean' &&
    typeof report.restore.noPrivileges === 'boolean'
      ? [
          `<tr><th>Ownership &amp; Privilege Isolation</th><td><code>noOwner=${report.restore.noOwner ? 'true' : 'false'}, noPrivileges=${report.restore.noPrivileges ? 'true' : 'false'}</code></td></tr>`,
        ]
      : []),
    `<tr><th>Restore Outcome</th><td><code>${report.restore.success ? 'SUCCESS' : 'FAILED'}</code> (exit code <code>${escapeHtml(String(report.restore.exitCode ?? 'n/a'))}</code>)</td></tr>`,
  ].join('\n          ');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none';">
<title>BackupCert Restore Verification Certificate — ${escapeHtml(report.drillId)}</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --border: #cbd5e1;
    --border-soft: #e2e8f0;
    --ink: #0f172a;
    --ink-muted: #475569;
    --pass-bg: #dcfce7;
    --pass-ink: #166534;
    --fail-bg: #fee2e2;
    --fail-ink: #991b1b;
    --accent: #0f172a;
    --chip-bg: #f1f5f9;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 13px;
    line-height: 1.5;
  }
  .certificate {
    max-width: 960px;
    margin: 0 auto;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 28px 32px;
  }
  header.cert-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    padding-bottom: 18px;
    border-bottom: 2px solid var(--accent);
    margin-bottom: 20px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .brand h1 {
    margin: 0;
    font-size: 20px;
    letter-spacing: -0.02em;
  }
  .brand .subtitle {
    margin: 2px 0 0;
    font-size: 12px;
    color: var(--ink-muted);
  }
  .status-banner {
    text-align: right;
  }
  .status-pill {
    display: inline-block;
    padding: 6px 14px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 13px;
    letter-spacing: 0.04em;
  }
  .status-pass { background: var(--pass-bg); color: var(--pass-ink); border: 1px solid #86efac; }
  .status-fail { background: var(--fail-bg); color: var(--fail-ink); border: 1px solid #fca5a5; }
  .meta-line {
    margin-top: 6px;
    font-size: 11px;
    color: var(--ink-muted);
  }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .kpi {
    border: 1px solid var(--border-soft);
    border-radius: 8px;
    padding: 12px 14px;
    background: #fcfdff;
  }
  .kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--ink-muted);
  }
  .kpi-value {
    margin-top: 4px;
    font-size: 17px;
    font-weight: 700;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 20px;
  }
  .chip {
    background: var(--chip-bg);
    border: 1px solid var(--border-soft);
    border-radius: 6px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
  }
  section.card {
    margin-bottom: 18px;
    border: 1px solid var(--border-soft);
    border-radius: 8px;
    padding: 14px 16px;
    break-inside: avoid;
  }
  section.error-box {
    border-color: #fca5a5;
    background: #fef2f2;
  }
  h2 {
    margin: 0 0 10px;
    font-size: 14px;
    letter-spacing: -0.01em;
    border-bottom: 1px solid var(--border-soft);
    padding-bottom: 6px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }
  th, td {
    text-align: left;
    padding: 7px 8px;
    border-bottom: 1px solid var(--border-soft);
    vertical-align: top;
    word-break: break-word;
  }
  th {
    background: #f8fafc;
    font-weight: 600;
    color: var(--ink-muted);
  }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  code {
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 11.5px;
  }
  .mono-block {
    margin: 8px 0 0;
    padding: 10px 12px;
    background: #f8fafc;
    border: 1px solid var(--border-soft);
    border-radius: 6px;
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
  }
  .pill {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 700;
  }
  .pill-pass { background: var(--pass-bg); color: var(--pass-ink); }
  .pill-fail { background: var(--fail-bg); color: var(--fail-ink); }
  .pill-muted { background: var(--chip-bg); color: var(--ink-muted); }
  .muted { color: var(--ink-muted); }
  footer.cert-footer {
    margin-top: 20px;
    padding-top: 12px;
    border-top: 1px solid var(--border-soft);
    display: flex;
    justify-content: space-between;
    font-size: 11px;
    color: var(--ink-muted);
  }
  @media print {
    @page { margin: 12mm; }
    body {
      background: #ffffff;
      padding: 0;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .certificate {
      border: none;
      padding: 0;
      max-width: none;
    }
    section.card, .kpi-grid, header.cert-header {
      break-inside: avoid;
    }
  }
</style>
</head>
<body>
  <main class="certificate">
    <header class="cert-header">
      <div class="brand">
        <svg width="36" height="36" viewBox="0 0 36 36" aria-hidden="true">
          <rect x="2" y="2" width="32" height="32" rx="8" fill="#0f172a"/>
          <path d="M18 7l9 4v7c0 5.5-3.8 9.6-9 11-5.2-1.4-9-5.5-9-11v-7l9-4z" fill="none" stroke="#38bdf8" stroke-width="2"/>
          <path d="M14 18.2l2.8 2.8L22.5 15" fill="none" stroke="#4ade80" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <div>
          <h1>BackupCert Restore Verification Certificate</h1>
          <p class="subtitle">Zero-Egress PostgreSQL Backup Recovery Drill Attestation</p>
        </div>
      </div>
      <div class="status-banner">
        <span class="status-pill ${isPass ? 'status-pass' : 'status-fail'}">${escapeHtml(report.status)}</span>
        <div class="meta-line">Drill ID: <code>${escapeHtml(report.drillId)}</code></div>
        <div class="meta-line">UTC: <code>${escapeHtml(report.timestampUtc)}</code></div>
        ${report.label ? `<div class="meta-line">Label: <code>${escapeHtml(report.label)}</code></div>` : ''}
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Measured RTO</div>
        <div class="kpi-value">${escapeHtml(formatDuration(report.timing.rtoMs))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">RTO Target</div>
        <div class="kpi-value">${rtoStatusBadge}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Tables Verified</div>
        <div class="kpi-value">${escapeHtml(String(report.inventory.tableCount))} (${escapeHtml(String(report.inventory.totalRows))} rows)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Assertions</div>
        <div class="kpi-value">${escapeHtml(String(passedAssertions))} / ${escapeHtml(String(totalAssertions))} passed</div>
      </div>
    </div>

    <div class="chips" aria-label="Compliance frameworks">
      ${frameworkBadges}
    </div>

    ${errorBlockHtml}

    ${diagnosticsBlockHtml}

    <section class="card">
      <h2>Recovery Timing &amp; RTO Breakdown</h2>
      <table>
        <tbody>
          <tr><th>Container Boot &amp; Postgres Ready</th><td>${escapeHtml(formatDuration(report.timing.bootDurationMs))}</td></tr>
          <tr><th>Backup Restore Duration</th><td>${escapeHtml(formatDuration(report.timing.restoreDurationMs))}</td></tr>
          <tr><th>Schema &amp; Assertions Verification</th><td>${escapeHtml(formatDuration(report.timing.verificationDurationMs))}</td></tr>
          <tr><th>Total Measured RTO</th><td><strong>${escapeHtml(formatDuration(report.timing.rtoMs))}</strong></td></tr>
          <tr><th>RTO Target Threshold</th><td>${rtoTargetDisplay}</td></tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Backup Artifact &amp; Isolated Execution Environment</h2>
      <table>
        <tbody>
          <tr><th>Backup File</th><td><code>${escapeHtml(report.backup.fileName)}</code></td></tr>
          <tr><th>File Size</th><td>${escapeHtml(formatBytes(report.backup.sizeBytes))}</td></tr>
          <tr><th>Backup SHA-256</th><td><code>${escapeHtml(report.backup.sha256)}</code></td></tr>
          <tr><th>Format (Detected / Used)</th><td><code>${escapeHtml(report.backup.detectedFormat)}</code> / <code>${escapeHtml(report.backup.formatUsed)}</code></td></tr>
          <tr><th>PostgreSQL Image</th><td><code>${escapeHtml(report.environment.pgImage)}</code></td></tr>
          <tr><th>PostgreSQL Version</th><td><code>${escapeHtml(report.environment.postgresVersion ?? 'Unavailable')}</code></td></tr>
          <tr><th>Network Isolation</th><td><code>--network ${escapeHtml(report.environment.networkMode)}</code> (zero outbound egress)</td></tr>
          <tr><th>Ephemeral Container Destroyed</th><td><code>${report.environment.containerDestroyed ? 'true' : 'false'}</code></td></tr>
          ${restoreProvenanceRowsHtml}
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Database Structural Inventory (Metadata Only)</h2>
      <p class="muted" style="margin:0 0 8px;">Verified <strong>${escapeHtml(String(report.inventory.schemaCount))}</strong> schema(s), <strong>${escapeHtml(String(report.inventory.tableCount))}</strong> table(s) (<strong>${escapeHtml(String(emptyTableCount))}</strong> empty), and <strong>${escapeHtml(String(report.inventory.totalRows))}</strong> total row(s). No raw row data is included.</p>
      <table>
        <thead>
          <tr><th>Schema</th><th>Table</th><th class="num">Columns</th><th class="num">Exact Row Count</th></tr>
        </thead>
        <tbody>
          ${tableRowsHtml}
        </tbody>
      </table>
    </section>

    ${extensionsSectionHtml}

    <section class="card">
      <h2>Verification Assertions</h2>
      <table>
        <thead>
          <tr><th>Type</th><th>Name</th><th>Result</th><th>Expected</th><th>Actual</th><th>Detail</th></tr>
        </thead>
        <tbody>
          ${assertionRowsHtml}
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Ed25519 Cryptographic Attestation</h2>
      <p class="muted" style="margin:0 0 8px;"><strong>Signing Scope:</strong> Only <code>backupcert-report.json</code> is cryptographically signed with Ed25519. This HTML report and <code>backupcert-report.md</code> are derived human-readable views of that JSON and are not independently signed. Always verify <code>backupcert-report.json</code> as the authoritative audit record.</p>
      <table>
        <tbody>
          <tr><th>Signature Algorithm</th><td><code>${escapeHtml(signature.algorithm)}</code></td></tr>
          <tr><th>Signing Key Mode</th><td><code>${escapeHtml(signature.keyMode)}</code></td></tr>
          <tr><th>Public Key Fingerprint (SHA-256)</th><td><code>${escapeHtml(signature.publicKeyFingerprintSha256)}</code></td></tr>
          <tr><th>Canonical Payload SHA-256</th><td><code>${escapeHtml(signature.payloadSha256)}</code></td></tr>
          <tr><th>Ed25519 Signature (Base64)</th><td><code>${escapeHtml(signature.valueBase64)}</code></td></tr>
        </tbody>
      </table>
      <pre class="mono-block">backupcert verify-sig backupcert-report.json --pubkey backupcert.pub</pre>
    </section>

    <footer class="cert-footer">
      <span>BackupCert v${escapeHtml(report.tool.version)} &middot; Schema v${escapeHtml(envelope.schemaVersion)}</span>
      <span>Zybric &middot; backupcert.com &middot; support@backupcert.com</span>
    </footer>
  </main>
</body>
</html>
`;
}
