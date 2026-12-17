import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { checkDockerUfwBypass } from './checks/docker-ufw-bypass.js';
import { checkExposedSensitivePaths } from './checks/exposed-sensitive-paths.js';
import { checkHttpSecurityHeaders } from './checks/http-security-headers.js';
import { checkSshdBaseline } from './checks/sshd-baseline.js';
import { checkTlsExpiry } from './checks/tls-expiry.js';

function toTextResult(payload: unknown) {
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(payload, null, 2)
      }
    ]
  };
}

export function createSentinelServer(): McpServer {
  const server = new McpServer({
    name: 'vps-sentinel-mcp',
    version: '1.0.0'
  });

  server.tool(
    'audit_docker_ufw_bypass',
    'Read-only parser for `docker ps` output that detects 0.0.0.0 or ::: port bindings bypassing UFW firewall rules.',
    {
      dockerPsOutput: z.string().describe('Raw stdout from `docker ps` or `docker ps --format`')
    },
    async ({ dockerPsOutput }) => toTextResult(checkDockerUfwBypass(dockerPsOutput))
  );

  server.tool(
    'audit_http_security_headers',
    'Read-only audit of HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).',
    {
      url: z.string().url().describe('Target HTTPS or HTTP URL to inspect'),
      allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
    },
    async ({ url, allowPrivateIps }) => toTextResult(await checkHttpSecurityHeaders(url, { allowPrivateIps }))
  );

  server.tool(
    'audit_exposed_sensitive_paths',
    'Read-only probe for exposed /.env, /.git/HEAD, /phpinfo.php, and /backup.sql paths with SSRF guard.',
    {
      baseUrl: z.string().url().describe('Base URL of the target web server'),
      allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
    },
    async ({ baseUrl, allowPrivateIps }) => toTextResult(await checkExposedSensitivePaths(baseUrl, { allowPrivateIps }))
  );

  server.tool(
    'audit_tls_expiry',
    'Read-only TLS certificate check via node:tls reporting validity and days remaining.',
    {
      host: z.string().min(1).describe('Hostname to connect via TLS'),
      port: z.number().int().min(1).max(65535).optional().default(443),
      warnDays: z.number().int().min(1).optional().default(14),
      allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
    },
    async ({ host, port, warnDays, allowPrivateIps }) => toTextResult(await checkTlsExpiry(host, { port, warnDays, allowPrivateIps }))
  );

  server.tool(
    'audit_sshd_baseline',
    'Read-only parser for /etc/ssh/sshd_config checking PermitRootLogin, PasswordAuthentication, and MaxAuthTries.',
    {
      sshdConfigContent: z.string().describe('Raw contents of sshd_config')
    },
    async ({ sshdConfigContent }) => toTextResult(checkSshdBaseline(sshdConfigContent))
  );

  return server;
}
