import net from 'node:net';
import dns from 'node:dns/promises';

function parseIpv4Parts(ip: string): number[] | null {
  if (!net.isIPv4(ip)) return null;
  return ip.split('.').map(Number);
}

function isPrivateIpv4Parts(parts: number[]): boolean {
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true; // Multicast & reserved/broadcast
  return false;
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback, or link-local range.
 */
export function isPrivateIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (normalized === 'localhost' || normalized === '::1' || normalized === '::') {
    return true;
  }

  if (normalized.startsWith('::ffff:')) {
    const rest = normalized.slice(7);
    const v4 = parseIpv4Parts(rest);
    if (v4) return isPrivateIpv4Parts(v4);
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1], 16);
      const lo = Number.parseInt(hexMatch[2], 16);
      return isPrivateIpv4Parts([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
    }
  }

  const v4 = parseIpv4Parts(normalized);
  if (v4) {
    return isPrivateIpv4Parts(v4);
  }

  if (net.isIPv6(normalized)) {
    const compressed = normalized.replace(/^(0+:)+/, '::');
    if (compressed === '::1' || compressed === '::' || normalized === '0:0:0:0:0:0:0:1') return true;
    const firstHextet = normalized.split(':')[0] ?? '';
    if (firstHextet.length === 4 && (firstHextet.startsWith('fc') || firstHextet.startsWith('fd'))) return true;
    if (normalized.startsWith('fe80:') || normalized.startsWith('ff')) return true;
    return false;
  }

  return false;
}

export type HostLookupFn = (hostname: string) => Promise<string[]>;

const defaultLookup: HostLookupFn = async (hostname: string) => {
  const records = await dns.lookup(hostname, { all: true });
  return records.map((r) => r.address);
};

/**
 * Validates a target URL against SSRF rules, blocking non-HTTP(S) schemes and private/loopback IPs.
 */
export async function assertSafePublicUrl(
  rawUrl: string,
  options: { allowPrivateIps?: boolean; lookup?: HostLookupFn } = {}
): Promise<URL> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }

  if (options.allowPrivateIps) {
    return parsed;
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`SSRF Guard blocked local hostname: ${host}`);
  }

  if (net.isIP(host)) {
    if (isPrivateIp(host)) {
      throw new Error(`SSRF Guard blocked private IP: ${host}`);
    }
    return parsed;
  }

  const lookup = options.lookup ?? defaultLookup;
  const addresses = await lookup(host);
  for (const addr of addresses) {
    if (isPrivateIp(addr)) {
      throw new Error(`SSRF Guard blocked hostname "${host}" resolving to private IP: ${addr}`);
    }
  }

  return parsed;
}
