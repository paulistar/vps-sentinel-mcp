# vps-sentinel-mcp

Read-only Model Context Protocol (MCP) server and CLI for Linux VPS, Docker, and cPanel security hardening audits.

## Architecture

```mermaid
flowchart LR
  Client["MCP Client / CLI"] --> Server["vps-sentinel-mcp (stdio / CLI)"]
  Server --> Docker["docker-ufw-bypass"]
  Server --> Headers["http-security-headers"]
  Server --> Paths["exposed-sensitive-paths + SSRF Guard"]
  Server --> TLS["tls-expiry (node:tls)"]
  Server --> SSHD["sshd-baseline"]
```

## Security Checks

| Check / MCP Tool | Target | What It Audits |
| :--- | :--- | :--- |
| `audit_docker_ufw_bypass` | `docker ps` output | Detects `0.0.0.0` or `:::` port bindings that bypass UFW iptables rules |
| `audit_http_security_headers` | HTTP(S) URL | Audits HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| `audit_exposed_sensitive_paths` | HTTP(S) Base URL | Probes `/.env`, `/.git/HEAD`, `/phpinfo.php`, `/backup.sql` with built-in SSRF protection |
| `audit_tls_expiry` | Host + Port | Inspects certificate validity and remaining days via `node:tls` |
| `audit_sshd_baseline` | `sshd_config` | Audits `PermitRootLogin`, `PasswordAuthentication`, and `MaxAuthTries` |
| `audit_gdpr_third_party_leaks` | HTML / URL | Audits pre-consent external fonts, unconsented third-party trackers, and JSON-LD presence |
| `get_tool_manifest_hash` | MCP Server | Returns canonical SHA-256 tool schema digests and safety annotations (`readOnlyHint`, `destructiveHint`) |

## Usage

### MCP Server (stdio)

```bash
npx vps-sentinel-mcp --mcp
```

### CLI Mode

```bash
npx vps-sentinel-mcp check-headers https://example.com
npx vps-sentinel-mcp check-paths https://example.com
npx vps-sentinel-mcp check-tls example.com 443
npx vps-sentinel-mcp check-sshd /etc/ssh/sshd_config
```

### Docker

```bash
docker build -t vps-sentinel-mcp .
docker run --rm -i vps-sentinel-mcp --mcp
```

## Development

```bash
npm install
npm test
npm run build
```

## License

MIT
