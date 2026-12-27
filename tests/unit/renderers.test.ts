import { describe, expect, it } from 'vitest';
import { generateEd25519KeyPair } from '../../src/crypto.js';
import { renderHtmlReport, renderMarkdownReport } from '../../src/renderers.js';
import { buildAndSignVerificationReport } from '../../src/verify.js';

describe('report renderers', () => {
  function makeEnvelope(rtoTargetSeconds: number | null, rtoMs: number) {
    const pair = generateEd25519KeyPair();
    return buildAndSignVerificationReport({
      drillId: '99999999-8888-7777-6666-555555555555',
      timestampUtc: '2026-12-27T12:30:00.000Z',
      label: 'staging <script>alert("xss")</script>',
      frameworks: ['SOC2-A1.2', 'ISO27001-8.13', 'DORA-Art12'],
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

  it('renders auditor-friendly Markdown with compliance mappings, RTO target, and verify-sig command', () => {
    const envelope = makeEnvelope(10, 1600);
    const md = renderMarkdownReport(envelope);

    expect(md).toContain('# BackupCert Restore Verification Report');
    expect(md).toContain('SOC2-A1.2');
    expect(md).toContain('ISO27001-8.13');
    expect(md).toContain('DORA-Art12');
    expect(md).toContain('PASS (Within Target)');
    expect(md).toContain('backupcert verify-sig backupcert-report.json --pubkey backupcert.pub');
    expect(md).toContain('https://backupcert.com');
    expect(md).toContain('support@zybric.com');
  });

  it('renders 100% self-contained printable HTML with ZERO external URLs and proper HTML escaping', () => {
    const envelope = makeEnvelope(1, 1600);
    const html = renderHtmlReport(envelope);

    // Zero external URLs anywhere in the HTML certificate
    expect(html).not.toMatch(/https?:\/\//i);
    // Zero script or external link tags
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<link\b/i);
    // Printable CSS rules present
    expect(html).toContain('@media print');
    // Escapes XSS payload in label
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    // Shows exceeded RTO target clearly
    expect(html).toContain('EXCEEDED');
    expect(html).toContain('Zybric');
    expect(html).toContain('support@zybric.com');
  });
});
