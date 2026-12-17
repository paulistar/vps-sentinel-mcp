import tls from 'node:tls';
import { CheckFinding, CheckResult } from '../types.js';
import { assertSafePublicUrl, HostLookupFn } from '../utils/ssrf.js';

export interface TlsCertificateInfo {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  authorized: boolean;
}

export type TlsProbeFn = (host: string, port: number) => Promise<TlsCertificateInfo>;

function firstString(val: string | string[] | undefined, fallback: string): string {
  if (Array.isArray(val)) return val[0] ?? fallback;
  return val ?? fallback;
}

const defaultTlsProbe: TlsProbeFn = (host: string, port: number) => {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: false },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          if (!cert || !cert.valid_to) {
            socket.destroy();
            reject(new Error(`No TLS certificate returned by ${host}:${port}`));
            return;
          }
          const validToMs = Date.parse(cert.valid_to);
          const daysRemaining = Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24));
          const info: TlsCertificateInfo = {
            subject: firstString(cert.subject?.CN, host),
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
      reject(new Error(`TLS connection timed out for ${host}:${port}`));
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
  options: { port?: number; warnDays?: number; allowPrivateIps?: boolean; lookup?: HostLookupFn; probeFn?: TlsProbeFn } = {}
): Promise<CheckResult<TlsCertificateInfo>> {
  const port = options.port ?? 443;
  const warnDays = options.warnDays ?? 14;

  const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  await assertSafePublicUrl(`https://${formattedHost}:${port}`, {
    allowPrivateIps: options.allowPrivateIps,
    lookup: options.lookup
  });

  const probe = options.probeFn ?? defaultTlsProbe;

  const cert = await probe(host, port);
  const findings: CheckFinding[] = [];

  if (cert.daysRemaining <= 0) {
    findings.push({
      check: 'tls-expiry',
      severity: 'high',
      title: `TLS certificate expired for ${host}`,
      detail: `Certificate expired on ${cert.validTo} (${cert.daysRemaining} days remaining).`,
      recommendation: 'Renew the TLS certificate immediately via Certbot, acme.sh, or cPanel AutoSSL.'
    });
  } else if (cert.daysRemaining <= warnDays) {
    findings.push({
      check: 'tls-expiry',
      severity: 'medium',
      title: `TLS certificate expiring soon for ${host}`,
      detail: `Certificate expires on ${cert.validTo} (${cert.daysRemaining} days remaining, threshold: ${warnDays}).`,
      recommendation: 'Verify automated certificate renewal (Certbot timer or AutoSSL) is healthy.'
    });
  }

  if (!cert.authorized) {
    findings.push({
      check: 'tls-expiry',
      severity: 'high',
      title: `Untrusted or self-signed TLS certificate on ${host}`,
      detail: `TLS handshake reported socket.authorized = false (issuer: ${cert.issuer}).`,
      recommendation: 'Install a certificate issued by a trusted CA such as Let\'s Encrypt.'
    });
  }

  return {
    ok: findings.length === 0,
    findings,
    metadata: cert
  };
}
