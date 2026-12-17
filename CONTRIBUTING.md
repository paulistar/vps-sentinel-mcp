# Contributing to vps-sentinel-mcp

1. Add new read-only check modules in `src/checks/<check-name>.ts` returning structured findings.
2. Export and register the new MCP tool in `src/server.ts`.
3. Add deterministic unit tests with mocked network/TLS/config inputs in `tests/`.
4. Run `npm run lint && npm test && npm run build` before opening a pull request.
