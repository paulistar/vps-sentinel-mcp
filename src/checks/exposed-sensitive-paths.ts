import { CheckFinding, CheckResult } from '../types.js';
import { assertSafePublicUrl, HostLookupFn } from '../utils/ssrf.js';
import { FetchLike } from './http-security-headers.js';

export const SENSITIVE_PATHS = ['/.env', '/.git/HEAD', '/phpinfo.php', '/backup.sql'] as const;

export interface PathProbeResult {
  path: string;
  status: number;
  exposed: boolean;
}

function isLikelyHtmlFallback(contentType: string | null, bodySample: string): boolean {
  const ct = (contentType ?? '').toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml+xml')) {
    return true;
  }
  const trimmed = bodySample.trimStart().toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

function matchesSensitiveArtifact(path: string, contentType: string | null, bodySample: string): boolean {
  if (isLikelyHtmlFallback(contentType, bodySample) && path !== '/phpinfo.php') {
    return false;
  }

  switch (path) {
    case '/.env':
      return /^[A-Z0-9_]{2,}=/m.test(bodySample);
    case '/.git/HEAD':
      return /^(?:ref:\s*refs\/|[0-9a-f]{40,64}\b)/im.test(bodySample.trim());
    case '/phpinfo.php':
      return /PHP Version|phpinfo\(\)|Zend Engine/i.test(bodySample);
    case '/backup.sql':
      return /(?:CREATE\s+TABLE|INSERT\s+INTO|--\s*(?:PostgreSQL|MySQL|MariaDB|pg_dump))/i.test(bodySample);
    default:
      return true;
  }
}

/**
 * Probes sensitive paths (/.env, /.git/HEAD, /phpinfo.php, /backup.sql) on a target URL
 * with SSRF protection enabled by default and content-signature checks to prevent SPA false positives.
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
    let exposed = false;
    if (res.status >= 200 && res.status < 300) {
      const contentType = res.headers?.get('content-type') ?? null;
      const bodySample = typeof res.text === 'function' ? (await res.text()).slice(0, 2048) : '';
      exposed = bodySample.length === 0 ? true : matchesSensitiveArtifact(sensitivePath, contentType, bodySample);
    }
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
