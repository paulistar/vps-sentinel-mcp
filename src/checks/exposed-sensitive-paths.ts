import { CheckFinding, CheckResult } from '../types.js';
import { assertSafePublicUrl, HostLookupFn } from '../utils/ssrf.js';
import { FetchLike } from './http-security-headers.js';

export const SENSITIVE_PATHS = ['/.env', '/.git/HEAD', '/phpinfo.php', '/backup.sql'] as const;

export interface PathProbeResult {
  path: string;
  status: number;
  exposed: boolean;
}

/**
 * Probes sensitive paths (/.env, /.git/HEAD, /phpinfo.php, /backup.sql) on a target URL
 * with SSRF protection enabled by default.
 */
export async function checkExposedSensitivePaths(
  baseUrl: string,
  options: { allowPrivateIps?: boolean; fetchFn?: FetchLike; lookup?: HostLookupFn } = {}
): Promise<CheckResult<{ baseUrl: string; probes: PathProbeResult[] }>> {
  const safeBase = await assertSafePublicUrl(baseUrl, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup
  });

  const fetchImpl = options.fetchFn ?? fetch;
  const probes: PathProbeResult[] = [];
  const findings: CheckFinding[] = [];

  for (const sensitivePath of SENSITIVE_PATHS) {
    const target = new URL(sensitivePath, safeBase.origin).toString();
    const res = await fetchImpl(target, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(5000)
    });
    const exposed = res.status >= 200 && res.status < 300;
    probes.push({ path: sensitivePath, status: res.status, exposed });

    if (exposed) {
      findings.push({
        check: 'exposed-sensitive-paths',
        severity: 'high',
        title: `Sensitive path exposed: ${sensitivePath}`,
        detail: `GET ${target} returned HTTP ${res.status}, indicating public exposure of a sensitive file.`,
        recommendation: `Block external access to ${sensitivePath} in Nginx/Apache/cPanel and rotate any exposed secrets.`
      });
    }
  }

  return {
    ok: findings.length === 0,
    findings,
    metadata: {
      baseUrl: safeBase.origin,
      probes
    }
  };
}
