import { CheckFinding, CheckResult } from '../types.js';

export interface SshdParsedConfig {
  permitRootLogin: string | null;
  passwordAuthentication: string | null;
  maxAuthTries: number | null;
}

/**
 * Parses an sshd_config file and evaluates PermitRootLogin, PasswordAuthentication,
 * and MaxAuthTries against hardening baselines.
 */
export function checkSshdBaseline(sshdConfigContent: string): CheckResult<SshdParsedConfig> {
  const directives = new Map<string, string>();
  const lines = sshdConfigContent.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^([A-Za-z0-9_]+)\s+(.+)$/.exec(trimmed);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const value = match[2].split('#')[0].trim();
    if (!directives.has(key)) {
      directives.set(key, value);
    }
  }

  const permitRootLogin = directives.get('permitrootlogin') ?? null;
  const passwordAuthentication = directives.get('passwordauthentication') ?? null;
  const permitEmptyPasswords = directives.get('permitemptypasswords') ?? null;
  const includeDirective = directives.get('include') ?? null;
  const maxAuthRaw = directives.get('maxauthtries');
  const maxAuthTries = maxAuthRaw !== undefined ? Number.parseInt(maxAuthRaw, 10) : null;

  const findings: CheckFinding[] = [];

  if (permitEmptyPasswords && permitEmptyPasswords.toLowerCase() === 'yes') {
    findings.push({
      check: 'sshd-baseline',
      severity: 'high',
      title: 'SSH PermitEmptyPasswords is enabled',
      detail: 'PermitEmptyPasswords is set to "yes", allowing login with empty passwords.',
      recommendation: 'Set "PermitEmptyPasswords no" in /etc/ssh/sshd_config.'
    });
  }

  if (includeDirective) {
    findings.push({
      check: 'sshd-baseline',
      severity: 'low',
      title: 'sshd_config uses Include drop-in files',
      detail: `Directive "Include ${includeDirective}" may override settings (e.g., 50-cloud-init.conf enabling PasswordAuthentication).`,
      recommendation: 'Verify all drop-in files matched by Include or run "sshd -T" to inspect effective runtime configuration.'
    });
  }

  if (!permitRootLogin || permitRootLogin.toLowerCase() === 'yes') {
    findings.push({
      check: 'sshd-baseline',
      severity: 'high',
      title: 'Root SSH login is enabled or unconfigured',
      detail: `PermitRootLogin is set to "${permitRootLogin ?? 'unset (default prohibit-password/yes)'}".`,
      recommendation: 'Set "PermitRootLogin no" in /etc/ssh/sshd_config and use a sudo user with SSH keys.'
    });
  }

  if (!passwordAuthentication || passwordAuthentication.toLowerCase() === 'yes') {
    findings.push({
      check: 'sshd-baseline',
      severity: 'high',
      title: 'SSH password authentication is enabled',
      detail: `PasswordAuthentication is set to "${passwordAuthentication ?? 'unset (default yes)'}".`,
      recommendation: 'Set "PasswordAuthentication no" in /etc/ssh/sshd_config after verifying SSH key login.'
    });
  }

  if (maxAuthTries === null || Number.isNaN(maxAuthTries) || maxAuthTries > 4) {
    findings.push({
      check: 'sshd-baseline',
      severity: 'medium',
      title: 'SSH MaxAuthTries exceeds recommended baseline',
      detail: `MaxAuthTries is "${maxAuthTries ?? 'unset (default 6)'}".`,
      recommendation: 'Set "MaxAuthTries 3" or "MaxAuthTries 4" in /etc/ssh/sshd_config to limit brute-force attempts.'
    });
  }

  return {
    ok: findings.length === 0,
    findings,
    metadata: {
      permitRootLogin,
      passwordAuthentication,
      maxAuthTries: Number.isNaN(maxAuthTries) ? null : maxAuthTries
    }
  };
}
