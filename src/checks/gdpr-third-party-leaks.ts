import { createHash } from 'node:crypto';
import { CheckFinding, CheckResult } from '../types.js';
import { FetchLike, HostLookupFn, safeFetchWithRedirects } from '../utils/ssrf.js';

export interface GdprLeakMetadata {
  url?: string;
  externalFontRequests: string[];
  unconsentedTrackers: string[];
  hasJsonLd: boolean;
}

const EXTERNAL_FONT_PATTERN =
  /(?:https?:)?\/\/(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net)[^\s"'<>)]*/gi;

const TRACKER_SIGNATURES: Array<{ name: string; pattern: RegExp }> = [
  { name: 'Google Tag Manager', pattern: /googletagmanager\.com\/(?:gtm\.js|gtag\/js)/i },
  { name: 'Meta Pixel', pattern: /connect\.facebook\.net/i },
  { name: 'LinkedIn Insight', pattern: /snap\.licdn\.com/i },
  { name: 'TikTok Pixel', pattern: /analytics\.tiktok\.com/i }
];

function getAttributeValue(attrs: string, attrName: string): string | null {
  const regex = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = regex.exec(attrs);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

export function auditHtmlForGdprThirdPartyLeaks(
  htmlContent: string,
  url?: string
): CheckResult<GdprLeakMetadata> {
  const cleanHtml = htmlContent.replace(/<!--[\s\S]*?-->/g, '');
  const findings: CheckFinding[] = [];
  const externalFontMatches = new Set<string>();
  const unconsentedTrackerSet = new Set<string>();
  let hasJsonLd = false;

  // Scan <link ...> tags for external fonts
  const linkRegex = /<link\b([^>]*)>/gi;
  let linkMatch: RegExpExecArray | null;
  while ((linkMatch = linkRegex.exec(cleanHtml)) !== null) {
    const href = getAttributeValue(linkMatch[1], 'href');
    if (href) {
      EXTERNAL_FONT_PATTERN.lastIndex = 0;
      const fm = EXTERNAL_FONT_PATTERN.exec(href);
      if (fm) externalFontMatches.add(fm[0]);
    }
  }

  // Scan <style ...>...</style> blocks for external font @import/url()
  const styleRegex = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;
  let styleMatch: RegExpExecArray | null;
  while ((styleMatch = styleRegex.exec(cleanHtml)) !== null) {
    EXTERNAL_FONT_PATTERN.lastIndex = 0;
    let fm: RegExpExecArray | null;
    while ((fm = EXTERNAL_FONT_PATTERN.exec(styleMatch[1])) !== null) {
      externalFontMatches.add(fm[0]);
    }
  }

  // Scan <script ...>...</script> tags linearly
  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptRegex.exec(cleanHtml)) !== null) {
    const attrs = scriptMatch[1];
    const body = scriptMatch[2];
    const scriptType = (getAttributeValue(attrs, 'type') ?? '').toLowerCase();

    if (scriptType === 'application/ld+json') {
      hasJsonLd = true;
      continue;
    }

    if (scriptType === 'text/plain' || scriptType === 'javascript/blocked') {
      continue;
    }

    const src = getAttributeValue(attrs, 'src') ?? '';
    const combined = `${src}\n${body}`;

    for (const tracker of TRACKER_SIGNATURES) {
      if (tracker.pattern.test(combined)) {
        unconsentedTrackerSet.add(tracker.name);
      }
    }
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

  const unconsentedTrackers = [...unconsentedTrackerSet];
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
    fetchFn?: FetchLike;
    lookup?: HostLookupFn;
  } = {}
): Promise<CheckResult<GdprLeakMetadata>> {
  const response = await safeFetchWithRedirects(url, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup,
    fetchFn: options.fetchFn,
    maxBytes: 1_048_576,
    maxRedirects: 5,
    timeoutMs: 8_000
  });
  return auditHtmlForGdprThirdPartyLeaks(response.bodyText, response.finalUrl);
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
