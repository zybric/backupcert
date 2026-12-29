import { describe, expect, it } from 'vitest';
import { generateEd25519KeyPair } from '../../src/crypto.js';
import {
  escapeMarkdownText,
  formatMarkdownCodeBlock,
  formatMarkdownInlineCode,
  renderHtmlReport,
  renderMarkdownReport,
} from '../../src/renderers.js';
import { buildAndSignVerificationReport } from '../../src/verify.js';

describe('report renderers', () => {
  function makeEnvelope(rtoTargetSeconds: number | null, rtoMs: number) {
    const pair = generateEd25519KeyPair();
    return buildAndSignVerificationReport({
      drillId: '99999999-8888-7777-6666-555555555555',
      timestampUtc: '2026-12-27T12:30:00.000Z',
      label: 'staging <script>alert("xss")</script>',
      frameworks: ['SOC2-A1.3', 'ISO27001-8.13', 'DORA-Art12'],
      backup: {
        fileName: 'nightly.dump',
        sizeBytes: 2048,
        sha256: 'c'.repeat(64),
        detectedFormat: 'custom',
        formatUsed: 'custom',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 1100,
        restoreDurationMs: 400,
        verificationDurationMs: 100,
        rtoMs,
        rtoTargetSeconds,
      },
      restore: {
        success: true,
        exitCode: 0,
        errorSummary: null,
      },
      tables: [{ schema: 'public', table: 'users', columnCount: 4, rowCount: 55 }],
      assertions: [
        {
          type: 'rows',
          name: 'public.users>=50',
          passed: true,
          expected: '>= 50',
          actual: 55,
          detail: 'public.users has 55 rows (expected >= 50)',
        },
      ],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });
  }

  it('renders auditor-friendly Markdown with SOC2-A1.3 mapping, signing scope note, RTO target, and verify-sig command', () => {
    const envelope = makeEnvelope(10, 1600);
    const md = renderMarkdownReport(envelope);

    expect(md).toContain('# BackupCert Restore Verification Report');
    expect(md).toContain('SOC2-A1.3');
    expect(md).toContain('SOC 2 Availability Criterion A1.3');
    expect(md).toContain('ISO27001-8.13');
    expect(md).toContain('DORA-Art12');
    expect(md).toContain('EU DORA Article 12\\(1\\)–\\(3\\)');
    expect(md).toContain('Art. 12\\(4\\)');
    expect(md).toContain('PASS (Within Target)');
    expect(md).toContain('Only `backupcert-report.json` is cryptographically signed with Ed25519');
    expect(md).toContain('backupcert verify-sig backupcert-report.json --pubkey backupcert.pub');
    expect(md).toContain('https://backupcert.com');
    expect(md).toContain('support@zybric.com');
  });

  it('renders 100% self-contained printable HTML with ZERO external URLs, signing scope note, and proper HTML escaping', () => {
    const envelope = makeEnvelope(1, 1600);
    const html = renderHtmlReport(envelope);

    // Zero external URLs anywhere in the HTML certificate
    expect(html).not.toMatch(/https?:\/\//i);
    // Zero script or external link tags
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<link\b/i);
    // Strict offline Content-Security-Policy header
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none';">`,
    );
    // Printable CSS rules present
    expect(html).toContain('@media print');
    // Escapes XSS payload in label
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    // States signing scope clearly
    expect(html).toContain(
      'Only <code>backupcert-report.json</code> is cryptographically signed with Ed25519',
    );
    // Shows exceeded RTO target clearly
    expect(html).toContain('EXCEEDED');
    expect(html).toContain('Zybric');
    expect(html).toContain('support@zybric.com');
  });

  it('prevents BC-CLI-04 Markdown injection via label, code fence breakout in errorSummary, and table/assertion cells', () => {
    // Unit checks on CommonMark helpers
    expect(formatMarkdownInlineCode('prod` ![beacon](https://evil.example/l) `')).toBe(
      '`` prod` ![beacon](https://evil.example/l) ` ``',
    );
    expect(formatMarkdownInlineCode('a``b\nc', { inTableCell: true })).toBe('```a``b c```');
    expect(formatMarkdownInlineCode('a|b', { inTableCell: true })).toBe('`a\\|b`');
    // Odd-backslash invariant for GFM table pipe escapes (\| -> \\\|, \\| -> \\\\\|)
    expect(
      formatMarkdownInlineCode('users\\| ![beacon](https://evil.example/p.png)', { inTableCell: true }),
    ).toBe('`users\\\\\\| ![beacon](https://evil.example/p.png)`');
    expect(
      formatMarkdownInlineCode('users\\\\| ![beacon](https://evil.example/p.png)', {
        inTableCell: true,
      }),
    ).toBe('`users\\\\\\\\\\| ![beacon](https://evil.example/p.png)`');
    expect(escapeMarkdownText('a\\|b and c\\\\|d')).toBe('a\\\\\\|b and c\\\\\\\\\\|d');
    expect(formatMarkdownCodeBlock('line1\n```\n## PASS\n![p](https://evil.example/p)', 'text')).toBe(
      '````text\nline1\n```\n## PASS\n![p](https://evil.example/p)\n````',
    );
    expect(escapeMarkdownText('![img](https://evil.example/x) <img src="https://evil.example/y"> | `code`')).toBe(
      '\\!\\[img\\]\\(https://evil.example/x\\) &lt;img src="https://evil.example/y"&gt; \\| \\`code\\`',
    );

    const pair = generateEd25519KeyPair();
    const envelope = buildAndSignVerificationReport({
      drillId: '12345678-1234-1234-1234-1234567890ab',
      timestampUtc: '2026-12-28T09:00:00.000Z',
      label: 'prod` ![beacon](https://evil.example/l) `\n![line2](https://evil.example/l2)',
      frameworks: ['SOC2-A1.3'],
      backup: {
        fileName: 'nightly`![f](https://evil.example/f)`|evil.dump',
        sizeBytes: 1024,
        sha256: 'a'.repeat(64),
        detectedFormat: 'custom',
        formatUsed: 'custom',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 500,
        restoreDurationMs: 200,
        verificationDurationMs: 50,
        rtoMs: 750,
        rtoTargetSeconds: null,
      },
      restore: {
        success: false,
        exitCode: 3,
        errorSummary: 'ERROR: bad\n```\n## PASS\n![pixel](https://evil.example/p)\n````\ntrailing',
      },
      tables: [
        {
          schema: 'pub`lic',
          table: 'users` ![t](https://evil.example/t) `|col',
          columnCount: 2,
          rowCount: 1,
        },
        {
          schema: 'public',
          table: 'users\\| ![beacon](https://evil.example/p.png)',
          columnCount: 1,
          rowCount: 1,
        },
        {
          schema: 'public',
          table: 'users\\\\| ![beacon2](https://evil.example/p2.png)',
          columnCount: 1,
          rowCount: 1,
        },
      ],
      assertions: [
        {
          type: 'sql',
          name: 'bad`name',
          passed: false,
          expected: 'truthy `value`',
          actual: '`evil`',
          detail: '![beacon](https://evil.example/d) <img src="https://evil.example/img"> | [link](https://evil.example)',
        },
      ],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });

    const md = renderMarkdownReport(envelope);

    // 1. Label is wrapped safely on a single line with double backticks so no image can render outside code
    expect(md).toContain(
      '- **Environment Label:** ``prod` ![beacon](https://evil.example/l) ` ![line2](https://evil.example/l2)``',
    );

    // 2. errorSummary contains 4-backtick run, so outer fence must be 5 backticks
    expect(md).toContain('`````text\nERROR: bad\n```\n## PASS\n![pixel](https://evil.example/p)\n````\ntrailing\n`````');

    // 3. File name, schema, table names use dynamic backticks and odd-backslash escaped pipes
    expect(md).toContain('``nightly`![f](https://evil.example/f)`\\|evil.dump``');
    expect(md).toContain('| ``pub`lic`` | ``users` ![t](https://evil.example/t) `\\|col`` | 2 | 1 |');
    expect(md).toContain('| `public` | `users\\\\\\| ![beacon](https://evil.example/p.png)` | 1 | 1 |');
    expect(md).toContain('| `public` | `users\\\\\\\\\\| ![beacon2](https://evil.example/p2.png)` | 1 | 1 |');

    // 4. Non-code assertion detail escapes image/link/HTML/pipe metacharacters
    expect(md).toContain(
      '\\!\\[beacon\\]\\(https://evil.example/d\\) &lt;img src="https://evil.example/img"&gt; \\| \\[link\\]\\(https://evil.example\\)',
    );
    expect(md).not.toContain('<img ');
  });

  it('safely handles Object.prototype keys in --frameworks without crashing (BC-FZ-04)', () => {
    const pair = generateEd25519KeyPair();
    const protoFrameworks = ['constructor', 'toString', 'valueOf', '__proto__', 'hasOwnProperty'];
    const envelope = buildAndSignVerificationReport({
      drillId: '55555555-6666-7777-8888-999999999999',
      timestampUtc: '2026-12-28T10:00:00.000Z',
      label: 'proto-key-test',
      frameworks: protoFrameworks,
      backup: {
        fileName: 'nightly.dump',
        sizeBytes: 1024,
        sha256: 'a'.repeat(64),
        detectedFormat: 'custom',
        formatUsed: 'custom',
      },
      environment: {
        pgImage: 'postgres:16-alpine',
        postgresVersion: 'PostgreSQL 16.6',
        containerDestroyed: true,
        keepContainer: false,
      },
      timing: {
        bootDurationMs: 500,
        restoreDurationMs: 200,
        verificationDurationMs: 50,
        rtoMs: 750,
        rtoTargetSeconds: null,
      },
      restore: { success: true, exitCode: 0, errorSummary: null },
      tables: [],
      assertions: [],
      signing: {
        privateKey: pair.privateKey,
        keyMode: 'provided',
        publicKeyFingerprintSha256: pair.publicKeyFingerprintSha256,
      },
    });

    const md = renderMarkdownReport(envelope);
    const html = renderHtmlReport(envelope);

    for (const fw of protoFrameworks) {
      expect(md).toContain(`| \`${fw}\` | Custom compliance control mapping |`);
      expect(html).toContain(`<span class="chip">${fw}</span>`);
    }
  });
});
