import net from 'node:net';
import tls from 'node:tls';
import { CheckFinding, CheckResult } from '../types.js';
import { createPinnedLookup, HostLookupFn, resolveAndPinPublicUrl } from '../utils/ssrf.js';

export interface TlsCertificateInfo {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  authorized: boolean;
}

export type TlsProbeFn = (
  host: string,
  port: number,
  pinned?: { resolvedIp: string | null; family: 4 | 6 | null }
) => Promise<TlsCertificateInfo>;

function firstString(val: string | string[] | undefined, fallback: string): string {
  if (Array.isArray(val)) return val[0] ?? fallback;
  return val ?? fallback;
}

const defaultTlsProbe: TlsProbeFn = (host: string, port: number, pinned) => {
  return new Promise((resolve, reject) => {
    const cleanHost = host.trim().replace(/^\[|\]$/g, '');
    const isIp = net.isIP(cleanHost) !== 0;
    const lookup =
      pinned?.resolvedIp && pinned.family
        ? createPinnedLookup(pinned.resolvedIp, pinned.family)
        : undefined;

    const socket = tls.connect(
      {
        host: cleanHost,
        port,
        ...(isIp ? {} : { servername: cleanHost }),
        ...(lookup ? { lookup } : {}),
        rejectUnauthorized: false
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          if (!cert || !cert.valid_to) {
            socket.destroy();
            reject(new Error(`No TLS certificate returned by ${cleanHost}:${port}`));
            return;
          }
          const validToMs = Date.parse(cert.valid_to);
          const diffMs = validToMs - Date.now();
          const daysRemaining =
            Number.isNaN(validToMs) || diffMs <= 0 ? 0 : Math.ceil(diffMs / (1000 * 60 * 60 * 24));
          const info: TlsCertificateInfo = {
            subject: firstString(cert.subject?.CN, cleanHost),
            issuer: firstString(cert.issuer?.O ?? cert.issuer?.CN, 'unknown'),
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            authorized: socket.authorized
          };
          socket.end();
          resolve(info);
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      }
    );

    socket.setTimeout(5000, () => {
      socket.destroy();
      reject(new Error(`TLS connection timed out for ${cleanHost}:${port}`));
    });
    socket.on('error', (err) => {
      reject(err);
    });
  });
};

/**
 * Checks TLS certificate validity and remaining days before expiration.
 */
export async function checkTlsExpiry(
  host: string,
  options: {
    port?: number;
    warnDays?: number;
    allowPrivateIps?: boolean;
    lookup?: HostLookupFn;
    probeFn?: TlsProbeFn;
  } = {}
): Promise<CheckResult<TlsCertificateInfo>> {
  const port = options.port ?? 443;
  const warnDays = options.warnDays ?? 14;
  const cleanHost = host.trim().replace(/^\[|\]$/g, '');
  const formattedHost = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost;

  const pinned = await resolveAndPinPublicUrl(`https://${formattedHost}:${port}`, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup
  });

  const probe = options.probeFn ?? defaultTlsProbe;
  const cert = await probe(cleanHost, port, {
    resolvedIp: pinned.resolvedIp,
    family: pinned.family
  });

  const findings: CheckFinding[] = [];
  const validToMs = Date.parse(cert.validTo);
  const validFromMs = Date.parse(cert.validFrom);

  if (Number.isNaN(validToMs) || cert.daysRemaining <= 0) {
    findings.push({
      check: 'tls-expiry',
      severity: 'high',
      title: `TLS certificate expired for ${cleanHost}`,
      detail: `Certificate expired on ${cert.validTo} (${cert.daysRemaining} days remaining).`,
      recommendation: 'Renew the TLS certificate immediately via Certbot, acme.sh, or cPanel AutoSSL.'
    });
  } else if (!Number.isNaN(validFromMs) && validFromMs > Date.now()) {
    findings.push({
      check: 'tls-expiry',
      severity: 'high',
      title: `TLS certificate not yet valid for ${cleanHost}`,
      detail: `Certificate validFrom (${cert.validFrom}) is in the future.`,
      recommendation: 'Verify server clock synchronization (NTP) and certificate issuance timestamps.'
    });
  } else if (cert.daysRemaining <= warnDays) {
    findings.push({
      check: 'tls-expiry',
      severity: 'medium',
      title: `TLS certificate expiring soon for ${cleanHost}`,
      detail: `Certificate expires on ${cert.validTo} (${cert.daysRemaining} days remaining, threshold: ${warnDays}).`,
      recommendation: 'Verify automated certificate renewal (Certbot timer or AutoSSL) is healthy.'
    });
  }

  if (!cert.authorized) {
    findings.push({
      check: 'tls-expiry',
      severity: 'high',
      title: `Untrusted or self-signed TLS certificate on ${cleanHost}`,
      detail: `TLS handshake reported socket.authorized = false (issuer: ${cert.issuer}).`,
      recommendation: "Install a certificate issued by a trusted CA such as Let's Encrypt."
    });
  }

  return {
    ok: findings.length === 0,
    findings,
    metadata: cert
  };
}
