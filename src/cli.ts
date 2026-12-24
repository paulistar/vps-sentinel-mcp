#!/usr/bin/env node
import fs from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { checkDockerUfwBypass } from './checks/docker-ufw-bypass.js';
import { checkExposedSensitivePaths } from './checks/exposed-sensitive-paths.js';
import { checkGdprThirdPartyLeaks } from './checks/gdpr-third-party-leaks.js';
import { checkHttpSecurityHeaders } from './checks/http-security-headers.js';
import { checkSshdBaseline } from './checks/sshd-baseline.js';
import { checkTlsExpiry } from './checks/tls-expiry.js';
import { createSentinelServer } from './server.js';

function printHelp(): void {
  console.log([
    'vps-sentinel-mcp - Read-only MCP server and CLI for VPS, Docker, and cPanel hardening',
    '',
    'Usage:',
    '  vps-sentinel-mcp                  Start MCP stdio server (default)',
    '  vps-sentinel-mcp --mcp            Start MCP stdio server',
    '  vps-sentinel-mcp check-headers <url>',
    '  vps-sentinel-mcp check-paths <baseUrl>',
    '  vps-sentinel-mcp check-tls <host> [port]',
    '  vps-sentinel-mcp check-sshd <path-to-sshd_config>',
    '  vps-sentinel-mcp check-docker <path-to-docker-ps-output>',
    '  vps-sentinel-mcp check-gdpr <url>'
  ].join('\n'));
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--mcp') {
    const server = createSentinelServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
    return;
  }

  if (cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'check-headers' && args[1]) {
    const result = await checkHttpSecurityHeaders(args[1]);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  if (cmd === 'check-paths' && args[1]) {
    const result = await checkExposedSensitivePaths(args[1]);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  if (cmd === 'check-tls' && args[1]) {
    if (args[2] && !/^\d+$/.test(args[2])) {
      throw new Error(`Invalid port: ${args[2]}`);
    }
    const port = args[2] ? Number.parseInt(args[2], 10) : 443;
    if (Number.isNaN(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid port: ${args[2]}`);
    }
    const result = await checkTlsExpiry(args[1], { port });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  if (cmd === 'check-sshd' && args[1]) {
    const content = fs.readFileSync(args[1], 'utf8');
    const result = checkSshdBaseline(content);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  if (cmd === 'check-docker' && args[1]) {
    const content = fs.readFileSync(args[1], 'utf8');
    const result = checkDockerUfwBypass(content);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  if (cmd === 'check-gdpr' && args[1]) {
    const result = await checkGdprThirdPartyLeaks(args[1]);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  printHelp();
  process.exit(2);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
});
