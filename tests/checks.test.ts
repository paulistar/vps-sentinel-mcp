import { describe, expect, it } from 'vitest';
import {
  assertSafePublicUrl,
  auditHtmlForGdprThirdPartyLeaks,
  auditSecurityHeadersMap,
  checkDockerUfwBypass,
  checkExposedSensitivePaths,
  checkGdprThirdPartyLeaks,
  checkHttpSecurityHeaders,
  checkSshdBaseline,
  checkTlsExpiry,
  computeToolManifestHash,
  createSentinelServer
} from '../src/index.js';

const PUBLIC_LOOKUP = async () => ['93.184.216.34'];

describe('docker-ufw-bypass', () => {
  it('flags 0.0.0.0 and ::: bindings while allowing 127.0.0.1', () => {
    const sample = [
      'CONTAINER ID   IMAGE          PORTS                                          NAMES',
      'a1b2c3d4e5f6   postgres:16    0.0.0.0:5432->5432/tcp, :::5432->5432/tcp      app-postgres',
      'f6e5d4c3b2a1   redis:7        127.0.0.1:6379->6379/tcp                       app-redis'
    ].join('\n');

    const result = checkDockerUfwBypass(sample);
    expect(result.ok).toBe(false);
    expect(result.metadata.bindings).toHaveLength(3);
    expect(result.findings).toHaveLength(2);
    expect(result.findings[0].check).toBe('docker-ufw-bypass');
  });

  it('passes when all bindings are localhost only', () => {
    const sample = 'f6e5d4c3b2a1   redis:7   127.0.0.1:6379->6379/tcp   app-redis';
    const result = checkDockerUfwBypass(sample);
    expect(result.ok).toBe(true);
    expect(result.findings).toHaveLength(0);
  });
});

describe('http-security-headers', () => {
  it('detects missing security headers and passes when all 6 are present', () => {
    const weak = auditSecurityHeadersMap({ 'x-frame-options': 'DENY' });
    expect(weak.ok).toBe(false);
    expect(weak.metadata.missing).toHaveLength(5);

    const strong = auditSecurityHeadersMap({
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'Content-Security-Policy': "default-src 'self'",
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=(), microphone=()'
    });
    expect(strong.ok).toBe(true);
    expect(strong.findings).toHaveLength(0);
  });

  it('audits headers via mocked fetch with SSRF protection', async () => {
    const mockFetch = async () =>
      new Response('ok', {
        status: 200,
        headers: { 'strict-transport-security': 'max-age=31536000' }
      });

    const res = await checkHttpSecurityHeaders('https://example.com', {
      fetchFn: mockFetch,
      lookup: PUBLIC_LOOKUP
    });
    expect(res.ok).toBe(false);
    expect(res.metadata.present).toContain('strict-transport-security');
    expect(res.metadata.missing).toContain('content-security-policy');
  });
});

describe('exposed-sensitive-paths and SSRF guard', () => {
  it('blocks private IPv4, loopback, hex IPv6-mapped, and metadata IPs by default', async () => {
    await expect(assertSafePublicUrl('http://127.0.0.1/.env')).rejects.toThrow(/SSRF Guard/);
    await expect(assertSafePublicUrl('http://[::ffff:7f00:1]/.env')).rejects.toThrow(/SSRF Guard/);
    await expect(assertSafePublicUrl('http://169.254.169.254/latest/meta-data')).rejects.toThrow(/SSRF Guard/);
    await expect(assertSafePublicUrl('http://10.0.0.5/')).rejects.toThrow(/SSRF Guard/);
    await expect(assertSafePublicUrl('http://localhost:8080/')).rejects.toThrow(/SSRF Guard/);
  });

  it('flags exposed /.env and /backup.sql with mocked fetch and ignores SPA HTML 200 fallbacks', async () => {
    const mockFetch = async (url: string) => {
      if (url.endsWith('/.env')) {
        return new Response('SECRET=1', { status: 200, headers: { 'content-type': 'text/plain' } });
      }
      if (url.endsWith('/backup.sql')) {
        return new Response('-- PostgreSQL dump\nCREATE TABLE users (id int);', {
          status: 200,
          headers: { 'content-type': 'application/sql' }
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const res = await checkExposedSensitivePaths('https://example.com', {
      fetchFn: mockFetch,
      lookup: PUBLIC_LOOKUP
    });
    expect(res.ok).toBe(false);
    expect(res.findings).toHaveLength(2);
    expect(res.findings.map((f) => f.title)).toEqual([
      'Sensitive path exposed: /.env',
      'Sensitive path exposed: /backup.sql'
    ]);

    const spaFallbackFetch = async () =>
      new Response('<!doctype html><html><body>SPA</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html; charset=utf-8' }
      });

    const spaRes = await checkExposedSensitivePaths('https://example.com', {
      fetchFn: spaFallbackFetch,
      lookup: PUBLIC_LOOKUP
    });
    expect(spaRes.ok).toBe(true);
    expect(spaRes.findings).toHaveLength(0);
  });

  it('flags weak HSTS max-age and permissive CSP directives', async () => {
    const { auditSecurityHeadersMap } = await import('../src/checks/http-security-headers.js');
    const weak = auditSecurityHeadersMap({
      'strict-transport-security': 'max-age=0',
      'content-security-policy': "default-src * 'unsafe-inline'",
      'x-frame-options': 'SAMEORIGIN',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=()'
    });
    expect(weak.ok).toBe(false);
    expect(weak.findings.map((f) => f.title)).toEqual([
      'Weak strict-transport-security max-age',
      'Permissive Content-Security-Policy directive'
    ]);
  });

  it('detects Docker triple-colon ::: and port ranges bypassing UFW', async () => {
    const { checkDockerUfwBypass } = await import('../src/checks/docker-ufw-bypass.js');
    const sample = 'abc123  postgres:16  :::5432->5432/tcp, 0.0.0.0:8080-8085->8080-8085/tcp  pg_db';
    const res = checkDockerUfwBypass(sample);
    expect(res.ok).toBe(false);
    expect(res.findings).toHaveLength(2);
  });
});

describe('tls-expiry', () => {
  it('blocks private IPs via SSRF guard', async () => {
    await expect(checkTlsExpiry('127.0.0.1')).rejects.toThrow(/SSRF Guard/);
  });

  it('flags expired or expiring certificates and passes healthy ones', async () => {
    const expiring = await checkTlsExpiry('example.com', {
      warnDays: 14,
      lookup: PUBLIC_LOOKUP,
      probeFn: async () => ({
        subject: 'example.com',
        issuer: "Let's Encrypt",
        validFrom: '2026-01-01',
        validTo: '2026-12-25',
        daysRemaining: 5,
        authorized: true
      })
    });
    expect(expiring.ok).toBe(false);
    expect(expiring.findings[0].severity).toBe('medium');

    const healthy = await checkTlsExpiry('example.com', {
      lookup: PUBLIC_LOOKUP,
      probeFn: async () => ({
        subject: 'example.com',
        issuer: "Let's Encrypt",
        validFrom: '2026-01-01',
        validTo: '2027-03-01',
        daysRemaining: 75,
        authorized: true
      })
    });
    expect(healthy.ok).toBe(true);
    expect(healthy.findings).toHaveLength(0);
  });
});

describe('sshd-baseline', () => {
  it('flags insecure PermitRootLogin, PasswordAuthentication, and MaxAuthTries', () => {
    const insecure = [
      '# OpenSSH config',
      'PermitRootLogin yes',
      'PasswordAuthentication yes',
      'MaxAuthTries 6'
    ].join('\n');

    const res = checkSshdBaseline(insecure);
    expect(res.ok).toBe(false);
    expect(res.findings).toHaveLength(3);
  });

  it('passes hardened sshd_config', () => {
    const hardened = [
      'PermitRootLogin no',
      'PasswordAuthentication no',
      'MaxAuthTries 3'
    ].join('\n');

    const res = checkSshdBaseline(hardened);
    expect(res.ok).toBe(true);
    expect(res.findings).toHaveLength(0);

    const withIncludeAndEmpty = [
      'Include /etc/ssh/sshd_config.d/*.conf',
      'PermitRootLogin no',
      'PasswordAuthentication no',
      'PermitEmptyPasswords yes',
      'MaxAuthTries 3'
    ].join('\n');
    const res2 = checkSshdBaseline(withIncludeAndEmpty);
    expect(res2.ok).toBe(false);
    expect(res2.findings).toHaveLength(2);
  });
});

describe('MCP server initialization', () => {
  it('creates an McpServer instance cleanly', () => {
    const server = createSentinelServer();
    expect(server).toBeDefined();
  });

  it('audits pre-consent Google Fonts and eager trackers via gdpr-third-party-leaks', async () => {
    const leakyHtml = `<!doctype html><html><head>
      <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter" />
      <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
    </head><body></body></html>`;

    const badRes = auditHtmlForGdprThirdPartyLeaks(leakyHtml, 'https://example.com');
    expect(badRes.ok).toBe(false);
    expect(badRes.metadata.externalFontRequests).toHaveLength(1);
    expect(badRes.metadata.unconsentedTrackers).toContain('Meta Pixel');
    expect(badRes.metadata.hasJsonLd).toBe(false);

    const cleanHtml = `<!doctype html><html><head>
      <script type="application/ld+json">{"@type":"Organization"}</script>
      <script type="text/plain" data-consent="marketing" src="https://connect.facebook.net/en_US/fbevents.js"></script>
    </head><body></body></html>`;
    const okRes = auditHtmlForGdprThirdPartyLeaks(cleanHtml, 'https://example.com');
    expect(okRes.ok).toBe(true);
    expect(okRes.metadata.hasJsonLd).toBe(true);

    await expect(checkGdprThirdPartyLeaks('http://127.0.0.1/')).rejects.toThrow(/SSRF Guard/);
  });

  it('computes deterministic SHA-256 tool manifest hashes', () => {
    const manifest = computeToolManifestHash([
      {
        name: 'audit_sshd_baseline',
        description: 'Read-only parser',
        parameterKeys: ['b', 'a'],
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
    ]);
    expect(manifest[0].sha256).toMatch(/^[a-f0-9]{64}$/);
  });
});
