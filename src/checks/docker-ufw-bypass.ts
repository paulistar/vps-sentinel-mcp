import { CheckFinding, CheckResult } from '../types.js';

export interface DockerPortBinding {
  container: string;
  hostIp: string;
  hostPort: string;
  containerPort: string;
}

function isLoopbackHostIp(hostIp: string): boolean {
  const clean = hostIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '::1' || clean === '127.0.0.1' || clean.startsWith('127.');
}

/**
 * Parses `docker ps` output or port binding lines and detects non-loopback port bindings
 * that bypass UFW iptables rules on Linux hosts.
 */
export function checkDockerUfwBypass(dockerPsOutput: string): CheckResult<{ bindings: DockerPortBinding[] }> {
  const lines = dockerPsOutput
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('CONTAINER ID'));

  const bindings: DockerPortBinding[] = [];
  const findings: CheckFinding[] = [];
  const portRegex =
    /(?:(\[[0-9a-fA-F:]+\]|:::|::|\d{1,3}(?:\.\d{1,3}){3}):)?(\d+(?:-\d+)?)->(\d+(?:-\d+)?\/(?:tcp|udp|sctp))/g;

  for (const line of lines) {
    const tokens = line.split(/\s{2,}|\t+/);
    const lastToken = tokens[tokens.length - 1] ?? 'unknown';
    const containerName = lastToken.includes('->') ? 'unknown' : lastToken;

    let match: RegExpExecArray | null;
    portRegex.lastIndex = 0;
    while ((match = portRegex.exec(line)) !== null) {
      const rawHostIp = match[1];
      const hostIp = !rawHostIp ? '0.0.0.0' : rawHostIp === ':::' ? '::' : rawHostIp;
      const hostPort = match[2];
      const containerPort = match[3];
      bindings.push({ container: containerName, hostIp, hostPort, containerPort });

      if (!isLoopbackHostIp(hostIp)) {
        findings.push({
          check: 'docker-ufw-bypass',
          severity: 'high',
          title: `Docker port ${hostPort} bound to ${hostIp} bypasses UFW`,
          detail: `Container "${containerName}" binds ${hostIp}:${hostPort}->${containerPort}, exposing it directly through Docker PREROUTING rules.`,
          recommendation: `Bind to localhost (127.0.0.1:${hostPort}:${containerPort.split('/')[0]}) behind a reverse proxy or configure ufw-docker.`
        });
      }
    }
  }

  return {
    ok: findings.length === 0,
    findings,
    metadata: { bindings }
  };
}
