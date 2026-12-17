import { CheckFinding, CheckResult, CheckSeverity } from '../types.js';
import { assertSafePublicUrl, HostLookupFn } from '../utils/ssrf.js';

export interface SecurityHeaderSpec {
  name: string;
  severity: CheckSeverity;
  recommendation: string;
}

export const REQUIRED_SECURITY_HEADERS: SecurityHeaderSpec[] = [
  {
    name: 'strict-transport-security',
    severity: 'high',
    recommendation: 'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" to enforce HTTPS.'
  },
  {
    name: 'content-security-policy',
    severity: 'high',
    recommendation: 'Define a restrictive Content-Security-Policy header to mitigate XSS and data injection.'
  },
  {
    name: 'x-frame-options',
    severity: 'medium',
    recommendation: 'Set "X-Frame-Options: DENY" or "SAMEORIGIN" to prevent clickjacking.'
  },
  {
    name: 'x-content-type-options',
    severity: 'medium',
    recommendation: 'Set "X-Content-Type-Options: nosniff" to disable MIME-type sniffing.'
  },
  {
    name: 'referrer-policy',
    severity: 'low',
    recommendation: 'Set "Referrer-Policy: strict-origin-when-cross-origin" to limit referrer leakage.'
  },
  {
    name: 'permissions-policy',
    severity: 'low',
    recommendation: 'Set a Permissions-Policy header to restrict unused browser APIs such as camera or microphone.'
  }
];

/**
 * Audits a normalized header map for standard HTTP security headers.
 */
export function auditSecurityHeadersMap(
  headers: Record<string, string | undefined>
): CheckResult<{ present: string[]; missing: string[] }> {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === 'string' && v.trim().length > 0) {
      normalized[k.toLowerCase()] = v.trim();
    }
  }

  const present: string[] = [];
  const missing: string[] = [];
  const findings: CheckFinding[] = [];

  for (const spec of REQUIRED_SECURITY_HEADERS) {
    if (normalized[spec.name]) {
      present.push(spec.name);
    } else {
      missing.push(spec.name);
      findings.push({
        check: 'http-security-headers',
        severity: spec.severity,
        title: `Missing ${spec.name} header`,
        detail: `Response does not include the "${spec.name}" security header.`,
        recommendation: spec.recommendation
      });
    }
  }

  return {
    ok: findings.length === 0,
    findings,
    metadata: { present, missing }
  };
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

/**
 * Fetches HTTP headers from a target URL (with SSRF guard) and audits security headers.
 */
export async function checkHttpSecurityHeaders(
  targetUrl: string,
  options: { allowPrivateIps?: boolean; fetchFn?: FetchLike; lookup?: HostLookupFn } = {}
): Promise<CheckResult<{ url: string; status: number; present: string[]; missing: string[] }>> {
  const safeUrl = await assertSafePublicUrl(targetUrl, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup
  });

  const fetchImpl = options.fetchFn ?? fetch;
  const response = await fetchImpl(safeUrl.toString(), {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(5000)
  });

  const headerMap: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headerMap[key.toLowerCase()] = value;
  });

  const audit = auditSecurityHeadersMap(headerMap);
  return {
    ok: audit.ok,
    findings: audit.findings,
    metadata: {
      url: safeUrl.toString(),
      status: response.status,
      present: audit.metadata.present,
      missing: audit.metadata.missing
    }
  };
}
