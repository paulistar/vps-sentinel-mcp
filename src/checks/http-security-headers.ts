import { CheckFinding, CheckResult, CheckSeverity } from '../types.js';
import { FetchLike, HostLookupFn, safeFetchWithRedirects } from '../utils/ssrf.js';

export type { FetchLike };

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

function hasWeakCspDirective(csp: string): string | null {
  const directives = csp
    .split(';')
    .map((d) => d.trim())
    .filter(Boolean);

  let hasScriptOrDefault = false;

  for (const dir of directives) {
    const tokens = dir.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (name !== 'default-src' && name !== 'script-src') continue;

    hasScriptOrDefault = true;
    const values = tokens.slice(1).map((t) => t.toLowerCase());
    const hasNonceOrHashOrStrict = values.some(
      (v) =>
        v.startsWith("'nonce-") ||
        v.startsWith("'sha256-") ||
        v.startsWith("'sha384-") ||
        v.startsWith("'sha512-") ||
        v === "'strict-dynamic'"
    );

    if (values.some((v) => v === '*' || v === 'http:' || v === 'https:' || v === 'data:')) {
      return `CSP contains wildcard (*) or broad scheme in ${name}: "${csp.slice(0, 120)}".`;
    }
    if (values.includes("'unsafe-eval'")) {
      return `CSP contains 'unsafe-eval' in ${name}: "${csp.slice(0, 120)}".`;
    }
    if (values.includes("'unsafe-inline'") && !hasNonceOrHashOrStrict) {
      return `CSP contains unmitigated 'unsafe-inline' in ${name}: "${csp.slice(0, 120)}".`;
    }
  }

  if (!hasScriptOrDefault) {
    return `CSP is missing both default-src and script-src directives: "${csp.slice(0, 120)}".`;
  }

  return null;
}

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
    const val = normalized[spec.name];
    if (!val) {
      missing.push(spec.name);
      findings.push({
        check: 'http-security-headers',
        severity: spec.severity,
        title: `Missing ${spec.name} header`,
        detail: `Response does not include the "${spec.name}" security header.`,
        recommendation: spec.recommendation
      });
      continue;
    }

    present.push(spec.name);

    if (spec.name === 'strict-transport-security') {
      const maxAgeMatch = /max-age\s*=\s*"?(\d+)"?/i.exec(val);
      const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : 0;
      if (!maxAgeMatch || maxAge < 15_552_000) {
        findings.push({
          check: 'http-security-headers',
          severity: 'high',
          title: 'Weak strict-transport-security max-age',
          detail: `HSTS header "${val}" sets max-age=${maxAge} (below 15552000 seconds / 6 months).`,
          recommendation: spec.recommendation
        });
      }
    } else if (spec.name === 'content-security-policy') {
      const cspIssue = hasWeakCspDirective(val);
      if (cspIssue) {
        findings.push({
          check: 'http-security-headers',
          severity: 'medium',
          title: 'Permissive Content-Security-Policy directive',
          detail: cspIssue,
          recommendation: spec.recommendation
        });
      }
    } else if (spec.name === 'x-content-type-options' && val.toLowerCase() !== 'nosniff') {
      findings.push({
        check: 'http-security-headers',
        severity: 'medium',
        title: 'Invalid x-content-type-options header',
        detail: `Expected "nosniff", received "${val}".`,
        recommendation: spec.recommendation
      });
    } else if (spec.name === 'x-frame-options' && !/^(?:DENY|SAMEORIGIN)$/i.test(val)) {
      findings.push({
        check: 'http-security-headers',
        severity: 'medium',
        title: 'Weak x-frame-options header',
        detail: `Expected "DENY" or "SAMEORIGIN", received "${val}".`,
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

/**
 * Fetches HTTP headers from a target URL (with SSRF guard, DNS pinning, and safe redirects) and audits security headers.
 */
export async function checkHttpSecurityHeaders(
  targetUrl: string,
  options: { allowPrivateIps?: boolean; fetchFn?: FetchLike; lookup?: HostLookupFn } = {}
): Promise<CheckResult<{ url: string; status: number; present: string[]; missing: string[] }>> {
  const response = await safeFetchWithRedirects(targetUrl, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup,
    fetchFn: options.fetchFn,
    maxBytes: 0,
    maxRedirects: 5,
    timeoutMs: 5000
  });

  const audit = auditSecurityHeadersMap(response.headers);
  return {
    ok: audit.ok,
    findings: audit.findings,
    metadata: {
      url: response.finalUrl,
      status: response.status,
      present: audit.metadata.present,
      missing: audit.metadata.missing
    }
  };
}
