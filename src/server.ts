import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { checkDockerUfwBypass } from './checks/docker-ufw-bypass.js';
import { checkExposedSensitivePaths } from './checks/exposed-sensitive-paths.js';
import {
  auditHtmlForGdprThirdPartyLeaks,
  checkGdprThirdPartyLeaks,
  computeToolManifestHash,
} from './checks/gdpr-third-party-leaks.js';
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

const TOOL_CATALOG = [
  {
    name: 'audit_docker_ufw_bypass',
    description:
      'Read-only parser for `docker ps` output that detects 0.0.0.0 or ::: port bindings bypassing UFW firewall rules.',
    parameterKeys: ['dockerPsOutput'],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'audit_http_security_headers',
    description:
      'Read-only audit of HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).',
    parameterKeys: ['url', 'allowPrivateIps'],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'audit_exposed_sensitive_paths',
    description:
      'Read-only probe for exposed /.env, /.git/HEAD, /phpinfo.php, and /backup.sql paths with SSRF guard.',
    parameterKeys: ['baseUrl', 'allowPrivateIps'],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'audit_tls_expiry',
    description: 'Read-only TLS certificate check via node:tls reporting validity and days remaining.',
    parameterKeys: ['host', 'port', 'warnDays', 'allowPrivateIps'],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'audit_sshd_baseline',
    description:
      'Read-only parser for /etc/ssh/sshd_config checking PermitRootLogin, PasswordAuthentication, and MaxAuthTries.',
    parameterKeys: ['sshdConfigContent'],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'audit_gdpr_third_party_leaks',
    description:
      'Read-only audit of HTML or live URLs for pre-consent Google Fonts, unconsented third-party trackers, and JSON-LD presence.',
    parameterKeys: ['url', 'htmlContent', 'allowPrivateIps'],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'get_tool_manifest_hash',
    description:
      'Read-only integrity manifest returning canonical SHA-256 hashes and safety annotations for all registered MCP tools.',
    parameterKeys: [],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

export function createSentinelServer(): McpServer {
  const server = new McpServer({
    name: 'vps-sentinel-mcp',
    version: '1.1.0'
  });

  server.registerTool(
    'audit_docker_ufw_bypass',
    {
      description: TOOL_CATALOG[0].description,
      inputSchema: {
        dockerPsOutput: z.string().describe('Raw stdout from `docker ps` or `docker ps --format`')
      },
      annotations: TOOL_CATALOG[0].annotations,
    },
    async ({ dockerPsOutput }) => toTextResult(checkDockerUfwBypass(dockerPsOutput))
  );

  server.registerTool(
    'audit_http_security_headers',
    {
      description: TOOL_CATALOG[1].description,
      inputSchema: {
        url: z.string().url().describe('Target HTTPS or HTTP URL to inspect'),
        allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
      },
      annotations: TOOL_CATALOG[1].annotations,
    },
    async ({ url, allowPrivateIps }) => toTextResult(await checkHttpSecurityHeaders(url, { allowPrivateIps }))
  );

  server.registerTool(
    'audit_exposed_sensitive_paths',
    {
      description: TOOL_CATALOG[2].description,
      inputSchema: {
        baseUrl: z.string().url().describe('Base URL of the target web server'),
        allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
      },
      annotations: TOOL_CATALOG[2].annotations,
    },
    async ({ baseUrl, allowPrivateIps }) => toTextResult(await checkExposedSensitivePaths(baseUrl, { allowPrivateIps }))
  );

  server.registerTool(
    'audit_tls_expiry',
    {
      description: TOOL_CATALOG[3].description,
      inputSchema: {
        host: z.string().min(1).describe('Hostname to connect via TLS'),
        port: z.number().int().min(1).max(65535).optional().default(443),
        warnDays: z.number().int().min(1).optional().default(14),
        allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
      },
      annotations: TOOL_CATALOG[3].annotations,
    },
    async ({ host, port, warnDays, allowPrivateIps }) => toTextResult(await checkTlsExpiry(host, { port, warnDays, allowPrivateIps }))
  );

  server.registerTool(
    'audit_sshd_baseline',
    {
      description: TOOL_CATALOG[4].description,
      inputSchema: {
        sshdConfigContent: z.string().describe('Raw contents of sshd_config')
      },
      annotations: TOOL_CATALOG[4].annotations,
    },
    async ({ sshdConfigContent }) => toTextResult(checkSshdBaseline(sshdConfigContent))
  );

  server.registerTool(
    'audit_gdpr_third_party_leaks',
    {
      description: TOOL_CATALOG[5].description,
      inputSchema: {
        url: z.string().url().optional().describe('Target HTTPS or HTTP URL to inspect'),
        htmlContent: z.string().optional().describe('Raw HTML string to audit offline'),
        allowPrivateIps: z.boolean().optional().default(false).describe('Allow private/loopback IPs (SSRF guard is enabled by default)')
      },
      annotations: TOOL_CATALOG[5].annotations,
    },
    async ({ url, htmlContent, allowPrivateIps }) => {
      if (htmlContent !== undefined) {
        return toTextResult(auditHtmlForGdprThirdPartyLeaks(htmlContent, url));
      }
      if (!url) {
        throw new Error('Provide either url or htmlContent to audit_gdpr_third_party_leaks.');
      }
      return toTextResult(await checkGdprThirdPartyLeaks(url, { allowPrivateIps }));
    }
  );

  server.registerTool(
    'get_tool_manifest_hash',
    {
      description: TOOL_CATALOG[6].description,
      inputSchema: {},
      annotations: TOOL_CATALOG[6].annotations,
    },
    async () =>
      toTextResult({
        server: 'vps-sentinel-mcp',
        version: '1.1.0',
        tools: computeToolManifestHash(TOOL_CATALOG),
      })
  );

  return server;
}
