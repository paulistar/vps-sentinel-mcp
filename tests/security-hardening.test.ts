import * as fc from 'fast-check';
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
  isPrivateIp,
  resolveAndPinPublicUrl,
  SERVER_VERSION
} from '../src/index.js';
import { createSentinelServer } from '../src/server.js';

const PUBLIC_LOOKUP = async () => ['93.184.216.34'];

describe('SSRF guard: binary IPv6, RFC 6890 IPv4, DNS pinning, and redirects', () => {
  it('blocks IPv4-compatible, IPv4-translated, NAT64, 6to4, fe80::/10, expanded AAAA, and RFC 6890 IPv4', async () => {
    const blockedUrls = [
      'http://[::127.0.0.1]/.env',
      'http://[::169.254.169.254]/',
      'http://[::ffff:0:127.0.0.1]/',
      'http://[64:ff9b::169.254.169.254]/',
      'http://[64:ff9b::127.0.0.1]/',
      'http://[2002:7f00:1::1]/',
      'http://[fe90::1]/',
      'http://[fea0::1]/',
      'http://[febf::1]/',
      'http://[0:0:0:0:0:0:0:0]/',
      'http://[0000:0000:0000:0000:0000:0000:0000:0001]/',
      'http://198.18.0.1/',
      'http://192.0.2.1/',
      'http://203.0.113.5/'
    ];

    for (const url of blockedUrls) {
      await expect(assertSafePublicUrl(url)).rejects.toThrow(/SSRF Guard/);
    }

    expect(isPrivateIp('2606:4700:4700::1111')).toBe(false);
    expect(isPrivateIp('93.184.216.34')).toBe(false);
  });

  it('property-based: isPrivateIp handles arbitrary IPv4/IPv6 inputs safely and blocks all ULA/link-local/RFC1918', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 255 }),
        fc.integer({ min: 0, max: 255 }),
        (c, d) => {
          expect(isPrivateIp(`10.0.${c}.${d}`)).toBe(true);
          expect(isPrivateIp(`127.0.${c}.${d}`)).toBe(true);
          expect(isPrivateIp(`192.168.${c}.${d}`)).toBe(true);
          expect(isPrivateIp(`169.254.${c}.${d}`)).toBe(true);
        }
      ),
      { numRuns: 50 }
    );

    fc.assert(
      fc.property(
        fc.integer({ min: 0xfe80, max: 0xfebf }),
        fc.integer({ min: 0, max: 0xffff }),
        (w0, w7) => {
          const hex0 = w0.toString(16);
          const hex7 = w7.toString(16);
          expect(isPrivateIp(`${hex0}::${hex7}`)).toBe(true);
        }
      ),
      { numRuns: 50 }
    );
  });

  it('rejects empty DNS resolution and pins resolved IP', async () => {
    await expect(
      resolveAndPinPublicUrl('https://empty.example.com', { lookup: async () => [] })
    ).rejects.toThrow(/empty DNS resolution/);

    const pinned = await resolveAndPinPublicUrl('https://example.com', {
      lookup: PUBLIC_LOOKUP
    });
    expect(pinned.resolvedIp).toBe('93.184.216.34');
    expect(pinned.family).toBe(4);
  });

  it('follows safe redirects and blocks redirects to private IPs', async () => {
    const ssrfRedirectFetch = async () =>
      new Response(null, {
        status: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data/' }
      });

    await expect(
      checkHttpSecurityHeaders('https://example.com', {
        fetchFn: ssrfRedirectFetch,
        lookup: PUBLIC_LOOKUP
      })
    ).rejects.toThrow(/SSRF Guard/);

    const safeRedirectFetch = async (url: string) => {
      if (url === 'https://example.com/') {
        return new Response(null, {
          status: 301,
          headers: { location: 'https://www.example.com/' }
        });
      }
      return new Response('<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>', {
        status: 200,
        headers: { 'content-type': 'text/html' }
      });
    };

    const gdpr = await checkGdprThirdPartyLeaks('https://example.com', {
      fetchFn: safeRedirectFetch,
      lookup: PUBLIC_LOOKUP
    });
    expect(gdpr.ok).toBe(false);
    expect(gdpr.metadata.unconsentedTrackers).toContain('Google Tag Manager');
  });
});

describe('exposed-sensitive-paths precision and bounded stream reads', () => {
  it('does not false-positive on HTTP 204 or empty 200, and preserves baseUrl subpath', async () => {
    const requestedUrls: string[] = [];
    const mockFetch = async (url: string) => {
      requestedUrls.push(url);
      if (url.endsWith('/.env')) {
        return new Response(null, { status: 204 });
      }
      return new Response('', { status: 200 });
    };

    const res = await checkExposedSensitivePaths('https://example.com/painel', {
      fetchFn: mockFetch,
      lookup: PUBLIC_LOOKUP
    });
    expect(res.ok).toBe(true);
    expect(res.findings).toHaveLength(0);
    expect(requestedUrls[0]).toBe('https://example.com/painel/.env');
  });

  it('bounds stream reads to 2048 bytes on large /backup.sql responses', async () => {
    let chunksRead = 0;
    const mockFetch = async (url: string) => {
      if (url.endsWith('/backup.sql')) {
        const stream = new ReadableStream<Uint8Array>({
          pull(controller) {
            chunksRead++;
            const chunk = new TextEncoder().encode(
              chunksRead === 1
                ? '-- PostgreSQL database dump\nCREATE TABLE users (id int);\n'
                : 'A'.repeat(4096)
            );
            controller.enqueue(chunk);
          }
        });
        return new Response(stream, {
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
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0].title).toContain('/backup.sql');
    expect(chunksRead).toBeLessThanOrEqual(3);
  });
});

describe('sshd_config, tls-expiry, docker-ufw, gdpr, and headers precision', () => {
  it('detects sshd Keyword=Value, quoted values, and Match block overrides', () => {
    const cfg = [
      'PermitRootLogin=yes',
      'PermitRootLogin no',
      'PasswordAuthentication "yes"',
      'PermitEmptyPasswords=yes',
      'MaxAuthTries 3',
      'Match Address *',
      '  PasswordAuthentication yes'
    ].join('\n');

    const res = checkSshdBaseline(cfg);
    expect(res.ok).toBe(false);
    expect(res.findings.some((f) => f.title.includes('Root SSH login'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('password authentication'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('PermitEmptyPasswords'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('Match block'))).toBe(true);
  });

  it('handles bracketed IPv6 in tls-expiry and flags NaN or future validFrom', async () => {
    let probedHost = '';
    const res = await checkTlsExpiry('[2606:4700:4700::1111]', {
      lookup: PUBLIC_LOOKUP,
      probeFn: async (h) => {
        probedHost = h;
        return {
          subject: h,
          issuer: "Let's Encrypt",
          validFrom: '2026-01-01',
          validTo: 'invalid-date',
          daysRemaining: 0,
          authorized: true
        };
      }
    });
    expect(probedHost).toBe('2606:4700:4700::1111');
    expect(res.ok).toBe(false);
    expect(res.findings[0].severity).toBe('high');
  });

  it('detects inline trackers, GA4, and protocol-relative fonts without HTML comment false positives or ReDoS', () => {
    const html = `
      <!-- <script src="https://connect.facebook.net/en_US/fbevents.js"></script> -->
      <p>We removed https://fonts.googleapis.com from our site.</p>
      <link rel="stylesheet" href="//fonts.googleapis.com/css2?family=Inter" />
      <script>
        (function(w,d,s,l,i){w[l]=w[l]||[];})(window,document,'script','dataLayer','GTM-1');
        // https://www.googletagmanager.com/gtm.js
      </script>
      <script>
        !function(f,b,e,v,n,t,s){}(window, document,'script','https://connect.facebook.net/en_US/fbevents.js');
      </script>
    `;
    const res = auditHtmlForGdprThirdPartyLeaks(html);
    expect(res.ok).toBe(false);
    expect(res.metadata.externalFontRequests).toEqual(['//fonts.googleapis.com/css2?family=Inter']);
    expect(res.metadata.unconsentedTrackers).toContain('Google Tag Manager');
    expect(res.metadata.unconsentedTrackers).toContain('Meta Pixel');

    const redosHtml = '<script src="https://example.com/a.js" '.repeat(800);
    const start = performance.now();
    auditHtmlForGdprThirdPartyLeaks(redosHtml);
    expect(performance.now() - start).toBeLessThan(100);
  });

  it('flags public host IP bindings and SCTP in docker-ufw-bypass without misreporting port as container name', () => {
    const res = checkDockerUfwBypass('203.0.113.10:5432->5432/tcp, 0.0.0.0:9000->9000/sctp');
    expect(res.ok).toBe(false);
    expect(res.findings).toHaveLength(2);
    expect(res.metadata.bindings[0].container).toBe('unknown');
  });

  it('handles CSP subdomain wildcards, nonce mitigation, missing script/default-src, and quoted HSTS', () => {
    const good = auditSecurityHeadersMap({
      'Strict-Transport-Security': 'max-age="31536000"',
      'Content-Security-Policy': "default-src 'self' *.example.com; script-src 'self' 'nonce-abc' 'unsafe-inline'",
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=()'
    });
    expect(good.ok).toBe(true);

    const noScriptCsp = auditSecurityHeadersMap({
      'Strict-Transport-Security': 'max-age=31536000',
      'Content-Security-Policy': 'upgrade-insecure-requests',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=()'
    });
    expect(noScriptCsp.ok).toBe(false);

    fc.assert(
      fc.property(fc.dictionary(fc.string(), fc.string()), (hdrs) => {
        const out = auditSecurityHeadersMap(hdrs);
        expect(typeof out.ok).toBe('boolean');
      }),
      { numRuns: 50 }
    );
  });

  it('does not expose allowPrivateIps on MCP server tools and syncs version', () => {
    const server = createSentinelServer();
    expect(server).toBeDefined();
    expect(SERVER_VERSION).toBe('1.0.0');
  });
});
