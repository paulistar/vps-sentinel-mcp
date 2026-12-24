import { CheckFinding, CheckResult } from '../types.js';

export interface SshdParsedConfig {
  permitRootLogin: string | null;
  passwordAuthentication: string | null;
  maxAuthTries: number | null;
}

function unquoteSshValue(raw: string): string {
  const withoutComment = raw.split('#')[0].trim();
  const quoted = /^"(.*)"$/.exec(withoutComment);
  return (quoted ? quoted[1] : withoutComment).trim();
}

/**
 * Parses an sshd_config file (including Keyword=Value, quoted values, and Match blocks)
 * and evaluates PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, and MaxAuthTries.
 */
export function checkSshdBaseline(sshdConfigContent: string): CheckResult<SshdParsedConfig> {
  const globalDirectives = new Map<string, string>();
  const matchBlocks: Array<{ header: string; directives: Map<string, string> }> = [];
  let currentMatch: { header: string; directives: Map<string, string> } | null = null;

  const lines = sshdConfigContent.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^([A-Za-z0-9_]+)(?:\s*=\s*|\s+)(.+)$/.exec(trimmed);
    if (!match) continue;

    const key = match[1].toLowerCase();
    const value = unquoteSshValue(match[2]);

    if (key === 'match') {
      currentMatch = { header: value, directives: new Map<string, string>() };
      matchBlocks.push(currentMatch);
      continue;
    }

    if (currentMatch) {
      if (!currentMatch.directives.has(key)) {
        currentMatch.directives.set(key, value);
      }
    } else if (!globalDirectives.has(key)) {
      globalDirectives.set(key, value);
    }
  }

  const permitRootLogin = globalDirectives.get('permitrootlogin') ?? null;
  const passwordAuthentication = globalDirectives.get('passwordauthentication') ?? null;
  const permitEmptyPasswords = globalDirectives.get('permitemptypasswords') ?? null;
  const includeDirective = globalDirectives.get('include') ?? null;
  const maxAuthRaw = globalDirectives.get('maxauthtries');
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

  if (maxAuthTries === null || Number.isNaN(maxAuthTries) || maxAuthTries <= 0 || maxAuthTries > 4) {
    findings.push({
      check: 'sshd-baseline',
      severity: 'medium',
      title: 'SSH MaxAuthTries exceeds recommended baseline',
      detail: `MaxAuthTries is "${maxAuthTries ?? 'unset (default 6)'}".`,
      recommendation: 'Set "MaxAuthTries 3" or "MaxAuthTries 4" in /etc/ssh/sshd_config to limit brute-force attempts.'
    });
  }

  for (const block of matchBlocks) {
    const mRoot = block.directives.get('permitrootlogin');
    if (mRoot && mRoot.toLowerCase() === 'yes') {
      findings.push({
        check: 'sshd-baseline',
        severity: 'high',
        title: `Match block (${block.header}) enables PermitRootLogin`,
        detail: `Conditional Match block "${block.header}" sets PermitRootLogin to "yes".`,
        recommendation: 'Set "PermitRootLogin no" inside Match blocks as well.'
      });
    }
    const mPass = block.directives.get('passwordauthentication');
    if (mPass && mPass.toLowerCase() === 'yes') {
      findings.push({
        check: 'sshd-baseline',
        severity: 'high',
        title: `Match block (${block.header}) enables PasswordAuthentication`,
        detail: `Conditional Match block "${block.header}" sets PasswordAuthentication to "yes".`,
        recommendation: 'Disable PasswordAuthentication inside Match blocks.'
      });
    }
    const mEmpty = block.directives.get('permitemptypasswords');
    if (mEmpty && mEmpty.toLowerCase() === 'yes') {
      findings.push({
        check: 'sshd-baseline',
        severity: 'high',
        title: `Match block (${block.header}) enables PermitEmptyPasswords`,
        detail: `Conditional Match block "${block.header}" sets PermitEmptyPasswords to "yes".`,
        recommendation: 'Disable PermitEmptyPasswords inside Match blocks.'
      });
    }
    const mTriesRaw = block.directives.get('maxauthtries');
    if (mTriesRaw !== undefined) {
      const mTries = Number.parseInt(mTriesRaw, 10);
      if (Number.isNaN(mTries) || mTries <= 0 || mTries > 4) {
        findings.push({
          check: 'sshd-baseline',
          severity: 'medium',
          title: `Match block (${block.header}) weakens MaxAuthTries`,
          detail: `Conditional Match block "${block.header}" sets MaxAuthTries to "${mTriesRaw}".`,
          recommendation: 'Keep MaxAuthTries <= 4 inside Match blocks.'
        });
      }
    }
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
