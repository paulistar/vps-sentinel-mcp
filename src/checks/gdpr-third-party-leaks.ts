import { createHash } from 'node:crypto';
import { CheckFinding, CheckResult } from '../types.js';
import { assertSafePublicUrl, HostLookupFn } from '../utils/ssrf.js';

export interface GdprLeakMetadata {
  url?: string;
  externalFontRequests: string[];
  unconsentedTrackers: string[];
  hasJsonLd: boolean;
}

const EXTERNAL_FONT_PATTERN =
  /https?:\/\/(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net)[^\s"'<>)]*/gi;

const TRACKER_SCRIPT_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  {
    name: 'Google Tag Manager',
    regex: /<script\b(?![^>]*\btype\s*=\s*["']text\/plain["'])[^>]*\bsrc\s*=\s*["'][^"']*googletagmanager\.com\/gtm\.js[^"']*["']/gi
  },
  {
    name: 'Meta Pixel',
    regex: /<script\b(?![^>]*\btype\s*=\s*["']text\/plain["'])[^>]*\bsrc\s*=\s*["'][^"']*connect\.facebook\.net[^"']*["']/gi
  },
  {
    name: 'LinkedIn Insight',
    regex: /<script\b(?![^>]*\btype\s*=\s*["']text\/plain["'])[^>]*\bsrc\s*=\s*["'][^"']*snap\.licdn\.com[^"']*["']/gi
  },
  {
    name: 'TikTok Pixel',
    regex: /<script\b(?![^>]*\btype\s*=\s*["']text\/plain["'])[^>]*\bsrc\s*=\s*["'][^"']*analytics\.tiktok\.com[^"']*["']/gi
  }
];

export function auditHtmlForGdprThirdPartyLeaks(
  htmlContent: string,
  url?: string
): CheckResult<GdprLeakMetadata> {
  const findings: CheckFinding[] = [];
  const externalFontMatches = new Set<string>();

  let fontMatch: RegExpExecArray | null;
  EXTERNAL_FONT_PATTERN.lastIndex = 0;
  while ((fontMatch = EXTERNAL_FONT_PATTERN.exec(htmlContent)) !== null) {
    externalFontMatches.add(fontMatch[0]);
  }
  const externalFontRequests = [...externalFontMatches];

  if (externalFontRequests.length > 0) {
    findings.push({
      check: 'gdpr-third-party-leaks',
      severity: 'medium',
      title: 'Pre-consent external font requests detected',
      detail: `Found ${externalFontRequests.length} external font URL(s) (${externalFontRequests.slice(0, 3).join(', ')}) that transmit visitor IPs to third parties on initial page load.`,
      recommendation:
        'Self-host WOFF2 fonts (e.g., via @fontsource) and remove external font CDNs from HTML and CSP directives.'
    });
  }

  const unconsentedTrackers: string[] = [];
  for (const tracker of TRACKER_SCRIPT_PATTERNS) {
    tracker.regex.lastIndex = 0;
    if (tracker.regex.test(htmlContent)) {
      unconsentedTrackers.push(tracker.name);
    }
  }

  if (unconsentedTrackers.length > 0) {
    findings.push({
      check: 'gdpr-third-party-leaks',
      severity: 'high',
      title: 'Eager third-party tracker scripts loaded before consent',
      detail: `Detected unconsented tracker script tags in initial HTML: ${unconsentedTrackers.join(', ')}.`,
      recommendation:
        'Gate third-party analytics/ad scripts behind Consent Mode v2 (default denied) or type="text/plain" until explicit user consent.'
    });
  }

  const hasJsonLd = /<script[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>/i.test(htmlContent);

  return {
    ok: findings.length === 0,
    findings,
    metadata: {
      ...(url ? { url } : {}),
      externalFontRequests,
      unconsentedTrackers,
      hasJsonLd
    }
  };
}

export async function checkGdprThirdPartyLeaks(
  url: string,
  options: {
    allowPrivateIps?: boolean;
    fetchFn?: typeof fetch;
    lookup?: HostLookupFn;
  } = {}
): Promise<CheckResult<GdprLeakMetadata>> {
  const safeUrl = await assertSafePublicUrl(url, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup
  });
  const fetchImpl = options.fetchFn ?? fetch;
  const response = await fetchImpl(safeUrl.toString(), {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(8_000)
  });
  const html = await response.text();
  return auditHtmlForGdprThirdPartyLeaks(html, safeUrl.toString());
}

export interface ToolManifestEntry {
  name: string;
  description: string;
  parameterKeys: string[];
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
  sha256: string;
}

export function computeToolManifestHash(
  tools: Array<Omit<ToolManifestEntry, 'sha256'>>
): ToolManifestEntry[] {
  return tools.map((tool) => {
    const canonical = JSON.stringify({
      name: tool.name,
      description: tool.description,
      parameterKeys: [...tool.parameterKeys].sort(),
      annotations: tool.annotations,
    });
    const sha256 = createHash('sha256').update(canonical, 'utf8').digest('hex');
    return { ...tool, sha256 };
  });
}
