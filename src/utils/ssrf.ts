import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import dns from 'node:dns/promises';

function parseIpv4Parts(ip: string): number[] | null {
  if (!net.isIPv4(ip)) return null;
  return ip.split('.').map(Number);
}

function isPrivateIpv4Parts(parts: number[]): boolean {
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local / Cloud Metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 Benchmarking / Mesh
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved/broadcast
  return false;
}

/**
 * Parses any valid IPv6 address (compressed, expanded, or IPv4-embedded) into 8 16-bit hextets.
 */
export function parseIpv6Hextets(rawIp: string): Uint16Array | null {
  const zoneIdx = rawIp.indexOf('%');
  const ip = (zoneIdx === -1 ? rawIp : rawIp.slice(0, zoneIdx)).trim().toLowerCase();
  if (!net.isIPv6(ip)) return null;

  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Parts(tok);
        if (!v4) return null;
        out.push(((v4[0] << 8) | v4[1]) & 0xffff);
        out.push(((v4[2] << 8) | v4[3]) & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0]);
  if (!left) return null;

  const words = new Uint16Array(8);
  if (doubleColonParts.length === 1) {
    if (left.length !== 8) return null;
    for (let i = 0; i < 8; i++) words[i] = left[i];
    return words;
  }

  const right = parseSide(doubleColonParts[1]);
  if (!right) return null;
  if (left.length + right.length > 8) return null;

  for (let i = 0; i < left.length; i++) {
    words[i] = left[i];
  }
  const rightOffset = 8 - right.length;
  for (let i = 0; i < right.length; i++) {
    words[rightOffset + i] = right[i];
  }
  return words;
}

function wordsToIpv4Parts(hi: number, lo: number): number[] {
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}

function isPrivateIpv6Words(w: Uint16Array): boolean {
  const allZeroPrefix5 = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0;

  // ::/128 (unspecified) and ::1/128 (loopback)
  if (allZeroPrefix5 && w[5] === 0 && w[6] === 0 && (w[7] === 0 || w[7] === 1)) {
    return true;
  }

  // ::/96 (IPv4-compatible IPv6)
  if (allZeroPrefix5 && w[5] === 0) {
    return isPrivateIpv4Parts(wordsToIpv4Parts(w[6], w[7]));
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (allZeroPrefix5 && w[5] === 0xffff) {
    return isPrivateIpv4Parts(wordsToIpv4Parts(w[6], w[7]));
  }

  // ::ffff:0:0:0/96 (IPv4-translated SIIT, RFC 2765)
  if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0xffff && w[5] === 0) {
    return isPrivateIpv4Parts(wordsToIpv4Parts(w[6], w[7]));
  }

  // 64:ff9b::/96 (NAT64 well-known) and 64:ff9b:1::/48 (NAT64 local-use)
  if (w[0] === 0x0064 && w[1] === 0xff9b) {
    if (w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) return true;
    if (w[2] === 0x0001) return true;
  }

  // 100::/64 (Discard-only)
  if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) {
    return true;
  }

  // 2001::/32 (Teredo) and 2001:db8::/32 (Documentation)
  if (w[0] === 0x2001 && (w[1] === 0x0000 || w[1] === 0x0db8)) {
    return true;
  }

  // 2002::/16 (6to4 embedding IPv4 in w1, w2)
  if (w[0] === 0x2002) {
    if (isPrivateIpv4Parts(wordsToIpv4Parts(w[1], w[2]))) {
      return true;
    }
  }

  // fc00::/7 (Unique Local Address)
  if ((w[0] & 0xfe00) === 0xfc00) {
    return true;
  }

  // fe80::/10 (Link-Local)
  if ((w[0] & 0xffc0) === 0xfe80) {
    return true;
  }

  // fec0::/10 (Deprecated Site-Local)
  if ((w[0] & 0xffc0) === 0xfec0) {
    return true;
  }

  // ff00::/8 (Multicast)
  if ((w[0] & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback, link-local, or reserved range.
 */
export function isPrivateIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (normalized === 'localhost' || normalized === '::1' || normalized === '::') {
    return true;
  }

  const v4 = parseIpv4Parts(normalized);
  if (v4) {
    return isPrivateIpv4Parts(v4);
  }

  if (normalized.includes('%') && net.isIPv6(normalized.slice(0, normalized.indexOf('%')))) {
    return true;
  }

  const words = parseIpv6Hextets(normalized);
  if (words) {
    return isPrivateIpv6Words(words);
  }

  return false;
}

export type HostLookupFn = (hostname: string) => Promise<string[]>;

export interface PinnedUrlResult {
  url: URL;
  resolvedIp: string | null;
  family: 4 | 6 | null;
}

const defaultLookup: HostLookupFn = async (hostname: string) => {
  const records = await dns.lookup(hostname, { all: true });
  return records.map((r) => r.address);
};

/**
 * Resolves and validates a target URL against SSRF rules, returning the pinned IP
 * to prevent DNS rebinding (TOCTOU) between validation and socket connection.
 */
export async function resolveAndPinPublicUrl(
  rawUrl: string,
  options: { allowPrivateIps?: boolean; lookup?: HostLookupFn } = {}
): Promise<PinnedUrlResult> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }

  if (options.allowPrivateIps) {
    return { url: parsed, resolvedIp: null, family: null };
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`SSRF Guard blocked local hostname: ${host}`);
  }

  if (net.isIP(host)) {
    if (isPrivateIp(host)) {
      throw new Error(`SSRF Guard blocked private IP: ${host}`);
    }
    return {
      url: parsed,
      resolvedIp: host,
      family: net.isIPv4(host) ? 4 : 6
    };
  }

  const lookup = options.lookup ?? defaultLookup;
  const addresses = await lookup(host);
  if (addresses.length === 0) {
    throw new Error(`SSRF Guard blocked hostname "${host}" with empty DNS resolution`);
  }

  for (const addr of addresses) {
    if (isPrivateIp(addr)) {
      throw new Error(`SSRF Guard blocked hostname "${host}" resolving to private IP: ${addr}`);
    }
  }

  const pinned = addresses[0];
  return {
    url: parsed,
    resolvedIp: pinned,
    family: net.isIPv4(pinned) ? 4 : 6
  };
}

/**
 * Validates a target URL against SSRF rules, blocking non-HTTP(S) schemes and private/loopback IPs.
 */
export async function assertSafePublicUrl(
  rawUrl: string,
  options: { allowPrivateIps?: boolean; lookup?: HostLookupFn } = {}
): Promise<URL> {
  const pinned = await resolveAndPinPublicUrl(rawUrl, options);
  return pinned.url;
}

export function createPinnedLookup(resolvedIp: string, family: 4 | 6): net.LookupFunction {
  return (_hostname: string, opts: unknown, cb?: unknown) => {
    const callback = (typeof opts === 'function' ? opts : cb) as (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number
    ) => void;
    const all = typeof opts === 'object' && opts !== null && (opts as { all?: boolean }).all === true;
    if (all) {
      callback(null, [{ address: resolvedIp, family }]);
    } else {
      callback(null, resolvedIp, family);
    }
  };
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface SafeHttpResponse {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  finalUrl: string;
}

async function readResponseBounded(res: Response, maxBytes: number): Promise<string> {
  if (maxBytes <= 0) return '';
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done || !value) break;
        const remaining = maxBytes - total;
        if (value.byteLength >= remaining) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
          await reader.cancel();
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, total).toString('utf8');
  }
  if (typeof res.text === 'function') {
    return (await res.text()).slice(0, maxBytes);
  }
  return '';
}

function requestWithPinnedIp(
  targetUrl: URL,
  pinned: PinnedUrlResult,
  headers: Record<string, string>,
  timeoutMs: number,
  maxBytes: number
): Promise<{ status: number; headers: Record<string, string>; bodyText: string }> {
  return new Promise((resolve, reject) => {
    const isHttps = targetUrl.protocol === 'https:';
    const mod = isHttps ? https : http;
    const lookupFn =
      pinned.resolvedIp && pinned.family
        ? createPinnedLookup(pinned.resolvedIp, pinned.family)
        : undefined;

    const req = mod.request(
      targetUrl,
      {
        method: 'GET',
        headers,
        timeout: timeoutMs,
        ...(lookupFn ? { lookup: lookupFn } : {})
      },
      (res) => {
        const respHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === 'string') respHeaders[k.toLowerCase()] = v;
          else if (Array.isArray(v)) respHeaders[k.toLowerCase()] = v.join(', ');
        }

        const status = res.statusCode ?? 0;
        if (maxBytes <= 0 || (status >= 300 && status < 400)) {
          res.resume();
          resolve({ status, headers: respHeaders, bodyText: '' });
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        let settled = false;

        const finish = () => {
          if (settled) return;
          settled = true;
          resolve({
            status,
            headers: respHeaders,
            bodyText: Buffer.concat(chunks, total).toString('utf8')
          });
        };

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const remaining = maxBytes - total;
          if (chunk.length >= remaining) {
            chunks.push(chunk.subarray(0, remaining));
            total += remaining;
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });

        res.on('end', finish);
        res.on('close', finish);
        res.on('error', (err) => {
          if (!settled) {
            settled = true;
            reject(err);
          }
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out for ${targetUrl.toString()}`));
    });
    req.on('error', reject);
    req.end();
  });
}

/**
 * Fetches an HTTP(S) URL with DNS pinning, bounded response streaming,
 * and per-hop SSRF validation on redirects (max 5 hops).
 */
export async function safeFetchWithRedirects(
  rawUrl: string,
  options: {
    allowPrivateIps?: boolean;
    lookup?: HostLookupFn;
    fetchFn?: FetchLike;
    headers?: Record<string, string>;
    timeoutMs?: number;
    maxBytes?: number;
    maxRedirects?: number;
  } = {}
): Promise<SafeHttpResponse> {
  const timeoutMs = options.timeoutMs ?? 5000;
  const maxBytes = options.maxBytes ?? 1_048_576;
  const maxRedirects = options.maxRedirects ?? 5;
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const pinned = await resolveAndPinPublicUrl(currentUrl, {
      allowPrivateIps: options.allowPrivateIps,
      lookup: options.lookup
    });

    let status: number;
    let respHeaders: Record<string, string> = {};
    let bodyText = '';

    if (options.fetchFn) {
      const res = await options.fetchFn(pinned.url.toString(), {
        method: 'GET',
        redirect: 'manual',
        headers: options.headers,
        signal: AbortSignal.timeout(timeoutMs)
      });
      status = res.status;
      res.headers?.forEach((v, k) => {
        respHeaders[k.toLowerCase()] = v;
      });
      if (status < 300 || status >= 400) {
        bodyText = await readResponseBounded(res, maxBytes);
      }
    } else {
      const nativeRes = await requestWithPinnedIp(
        pinned.url,
        pinned,
        options.headers ?? {},
        timeoutMs,
        maxBytes
      );
      status = nativeRes.status;
      respHeaders = nativeRes.headers;
      bodyText = nativeRes.bodyText;
    }

    if (status >= 300 && status < 400 && respHeaders['location']) {
      if (hop === maxRedirects) {
        throw new Error(`Too many redirects (>${maxRedirects}) while fetching ${rawUrl}`);
      }
      currentUrl = new URL(respHeaders['location'], pinned.url).toString();
      continue;
    }

    return {
      status,
      headers: respHeaders,
      bodyText,
      finalUrl: pinned.url.toString()
    };
  }

  throw new Error(`Too many redirects while fetching ${rawUrl}`);
}
