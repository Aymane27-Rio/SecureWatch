const SSH_FINDINGS = {
  permitrootlogin: {
    title: 'Review direct root SSH access',
    explanation: 'Direct root login exposes the most privileged account to remote authentication.',
  },
  passwordauthentication: {
    title: 'Review SSH password authentication',
    explanation: 'Password login can be exposed to guessing and credential reuse when SSH is reachable.',
  },
  permitemptypasswords: {
    title: 'Disable empty-password SSH access',
    explanation: 'An account with no password may be able to authenticate without a credential.',
  },
  pubkeyauthentication: {
    title: 'Review SSH public-key authentication',
    explanation: 'Public-key authentication provides a stronger alternative when password login is restricted.',
  },
  maxauthtries: {
    title: 'Review SSH authentication attempts',
    explanation: 'A high per-connection attempt limit gives an attacker more guesses before disconnecting.',
  },
}

const NETWORK_SCOPE_GUIDANCE = {
  loopback: {
    explanation: 'This socket is bound to a loopback address. The scan does not identify its owning process or show whether forwarding or a proxy makes it reachable from elsewhere.',
    recommended: 'Confirm the local service is expected and review any proxy or forwarding path',
  },
  wildcard: {
    explanation: 'This socket uses a wildcard bind address and may accept traffic on multiple local interfaces. Firewall and routing still determine reachability; the scan does not identify its owning process.',
    recommended: 'Confirm the service is required and restrict its bind address or network access where appropriate',
  },
  specific: {
    explanation: 'This socket is bound to a specific local address. The scan does not identify its owning process or determine whether other hosts can reach it.',
    recommended: 'Confirm the service and intended access to this local address',
  },
}

const FIREWALL_FINDINGS = {
  'UFW inactive': {
    current: 'UFW inactive',
    explanation: 'SecureWatch observed that UFW is inactive. This does not show whether another host or network firewall controls traffic.',
    recommended: 'Review the host policy and required access before changing firewall state',
  },
  'firewalld inactive': {
    current: 'firewalld inactive',
    explanation: 'SecureWatch observed that firewalld is inactive. This does not show whether another host or network firewall controls traffic.',
    recommended: 'Review the host policy and required access before changing firewall state',
  },
  'nftables ruleset is empty': {
    current: 'nftables ruleset empty',
    explanation: 'The nftables ruleset was empty when checked. Another firewall layer may still control traffic.',
    recommended: 'Confirm which firewall layer owns policy, then review required inbound and forwarded traffic',
  },
  'nftables ruleset present; verify that it filters host traffic': {
    current: 'nftables rules present',
    explanation: 'Rules are present, but their presence alone does not show that traffic is filtered or that the policy is effective.',
    recommended: 'Review the relevant chains, hooks, and policies for required traffic',
  },
  'nftables filter chains detected; review their rules and policies': {
    current: 'nftables filter chains detected',
    explanation: 'Filter chains exist, but SecureWatch does not evaluate whether their rules and policies provide the intended protection.',
    recommended: 'Review chain hooks, default policies, and rules against the host access requirements',
  },
  'No supported firewall tool installed': {
    current: 'No supported firewall tool detected',
    explanation: 'SecureWatch did not find UFW, firewalld, or nftables. This does not establish whether another firewall layer is in use.',
    recommended: 'Identify the firewall owner and network boundary before deciding whether host controls are needed',
  },
}

const PACKAGE_MANAGER_LABELS = {
  apt: 'APT',
  dnf: 'DNF',
  dnf5: 'DNF5',
  zypper: 'Zypper',
  pacman: 'Pacman',
  apk: 'APK',
}

const ACCOUNT_FINDINGS = {
  'Unexpected UID 0 account detected': {
    title: 'Review root-equivalent account',
    explanation: 'This local account has UID 0 and therefore root-equivalent privileges. SecureWatch flags non-root usernames with UID 0 without determining whether they are authorized.',
    setting: 'Local account UID',
    recommended: 'Verify its owner, purpose, and provisioning source; change or remove it only through the approved account process',
  },
  'No root account uses UID 0': {
    title: 'Review the local root account',
    explanation: 'No account named root with UID 0 was found in the local /etc/passwd file. This check does not inspect remote identity sources.',
    setting: 'Local root account',
    current: 'Root UID 0 entry not found',
    recommended: 'Review local account and system recovery configuration before making account changes',
  },
  'Multiple root entries use UID 0': {
    title: 'Review duplicate root entries',
    explanation: 'The local account database contains multiple root entries with UID 0. Review them before changing the account database.',
    setting: 'Local root account',
    recommended: 'Resolve duplicate entries through approved account management while preserving recovery access',
  },
}

const IPV4_ADDRESS = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

const INTEGRITY_FINDINGS = new Set([
  'Tracked file changed since baseline',
  'Tracked file is missing',
  'Tracked path was replaced with a symlink',
  'Tracked file is no longer a regular file',
  'AIDE found differences',
])

export const REMEDIATION_PERSONAS = [
  {
    value: 'standard',
    label: 'Standard user',
    sshAdvice: 'Ask the host administrator to review this setting. Before restricting SSH access, confirm that an authorized admin account and recovery path still work.',
    networkAdvice: 'Ask the host administrator to identify the service and confirm whether it should be listening. Do not block the port until remote access and dependent services are understood.',
    firewallAdvice: 'Ask the host administrator which firewall controls this system. Confirm remote access and recovery options before changing any rules.',
    packageAdvice: 'Ask the system administrator to review the package manager update list and plan a maintenance window. This count alone does not show whether security fixes are included.',
    accountAdvice: 'Ask the system administrator to verify the account owner and purpose. Do not rename, delete, or change account IDs until recovery access is confirmed.',
    integrityAdvice: 'Ask the system administrator to compare the reported change with approved maintenance records. Do not reset an integrity baseline before the change is understood.',
    authAdvice: 'Ask the system administrator to review surrounding authentication records and check whether the attempts match expected users, services, or addresses. Do not block an address or disable an account from a count alone.',
    malwareAdvice: 'Ask the system administrator to inspect rkhunter’s detailed log and verify warnings against trusted package and host state. Do not quarantine or delete files based only on a warning count.',
  },
  {
    value: 'developer',
    label: 'Developer',
    sshAdvice: 'Test the change in staging and check deployment automation, service accounts, and SSH Match rules before applying it to production.',
    networkAdvice: 'Identify the owning process and service, then verify its bind address and deployment need. Test any restriction in staging and update the managed service or firewall configuration through your deployment workflow.',
    firewallAdvice: 'Identify the firewall manager and source of truth, including host configuration, deployment automation, and container networking. Test policy changes in staging and preserve a working recovery path.',
    packageAdvice: 'Review package changes, advisories, dependencies, and restart requirements. Validate updates in staging and roll them out through the usual deployment process.',
    accountAdvice: 'Check the system image and provisioning configuration for the account source. Test approved changes outside production and preserve an administrative recovery path.',
    integrityAdvice: 'Compare file changes with source control, package updates, and deployment records. Refresh a baseline only after confirming the host and file state are trusted.',
    authAdvice: 'Correlate the entries with centralized authentication, VPN, CI, and deployment logs. Check service accounts and automation before changing rate limits, keys, or account policy.',
    malwareAdvice: 'Correlate warnings with package upgrades, deployment records, and trusted hashes. Verify suspicious files in a known-good environment before removing or quarantining them.',
  },
  {
    value: 'pentester',
    label: 'Pentester',
    sshAdvice: 'Record the effective setting and evaluated connection context as evidence. Do not change a target unless the engagement explicitly authorizes remediation.',
    networkAdvice: 'Record the protocol and port, then test reachability only within the authorized scope. A local listening socket alone does not establish external exposure; do not change the target unless remediation is explicitly authorized.',
    firewallAdvice: 'Record the detected firewall status and policy evidence available in scope. Validate reachability only within the authorized engagement; do not alter target rules unless remediation is explicitly authorized.',
    packageAdvice: 'Record the package manager and reported update count. The scan does not identify packages or advisories; do not install updates on a target without explicit authorization.',
    accountAdvice: 'Record account evidence only as permitted by the engagement scope. Do not modify or remove accounts unless the target owner explicitly authorizes remediation.',
    integrityAdvice: 'Record the reported paths and change types within the engagement scope. Do not alter files or replace a baseline without explicit authorization.',
    authAdvice: 'Treat these local counts as partial evidence and correlate only within scope. Do not block sources, test credentials, or change accounts without explicit authorization.',
    malwareAdvice: 'Record the warning count and collect detailed output only within scope. Do not remove files or modify the target unless remediation is explicitly authorized.',
  },
]

export function getRemediation(event, persona = 'standard') {
  const data = event?._data ?? event?.data
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null

  const audience = REMEDIATION_PERSONAS.find((item) => item.value === persona)
    || REMEDIATION_PERSONAS[0]

  if (event?.category === 'network') {
    const protocol = String(data.proto || '').toLowerCase()
    if (!['number', 'string'].includes(typeof data.port)) return null
    if (typeof data.port === 'string' && !/^\d{1,5}$/.test(data.port)) return null
    const port = Number(data.port)
    if (!['tcp', 'tcp6', 'udp', 'udp6'].includes(protocol)) return null
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null
    const bindAddress = typeof data.bind_address === 'string'
      && data.bind_address.length <= 255 && data.bind_address.trim() === data.bind_address
      ? data.bind_address
      : ''
    const endpoint = bindAddress
      ? `${bindAddress.includes(':') ? `[${bindAddress}]` : bindAddress}:${port}`
      : `port ${port}`
    const scopeGuidance = bindAddress && Object.hasOwn(NETWORK_SCOPE_GUIDANCE, data.bind_scope)
      ? NETWORK_SCOPE_GUIDANCE[data.bind_scope]
      : null

    return {
      title: 'Review listening service',
      explanation: scopeGuidance?.explanation
        || 'A local socket is listening on this port. The scan does not identify its owning process or determine whether the socket is reachable from other hosts.',
      setting: 'Listening socket',
      current: `${protocol.toUpperCase()} ${endpoint}`,
      recommended: scopeGuidance?.recommended
        || 'Confirm the service is required and limit access to trusted interfaces or hosts',
      context: '',
      advice: audience.networkAdvice,
    }
  }

  if (event?.category === 'firewall') {
    if (!Object.hasOwn(FIREWALL_FINDINGS, event.summary)) return null
    const finding = FIREWALL_FINDINGS[event.summary]
    return {
      title: 'Review firewall policy',
      explanation: finding.explanation,
      setting: 'Firewall status',
      current: finding.current,
      recommended: finding.recommended,
      context: '',
      advice: audience.firewallAdvice,
    }
  }

  if (event?.category === 'packages') {
    if (!Number.isSafeInteger(data.count) || data.count < 1) return null
    if (!Object.hasOwn(PACKAGE_MANAGER_LABELS, data.manager)) return null
    const manager = PACKAGE_MANAGER_LABELS[data.manager]
    return {
      title: 'Review package updates',
      explanation: `The scan reported ${data.count} upgradable packages through ${manager}. It does not list package names or determine whether updates contain security fixes.`,
      setting: 'Package updates',
      current: `${data.count} available through ${manager}`,
      recommended: 'Review package names, advisories, compatibility, and restart needs before scheduling updates',
      context: '',
      advice: audience.packageAdvice,
    }
  }

  if (event?.category === 'accounts') {
    if (!Object.hasOwn(ACCOUNT_FINDINGS, event.summary)) return null
    const finding = ACCOUNT_FINDINGS[event.summary]
    let current = finding.current

    if (event.summary === 'Unexpected UID 0 account detected') {
      if (typeof data.user !== 'string' || !data.user || data.user.length > 256) return null
      current = `${data.user} (UID 0)`
    } else if (event.summary === 'Multiple root entries use UID 0') {
      if (!Number.isSafeInteger(data.entries) || data.entries < 2) return null
      current = `${data.entries} root entries use UID 0`
    } else if (
      !Number.isSafeInteger(data.uid_zero_accounts)
      || data.uid_zero_accounts < 0
    ) {
      return null
    }

    return {
      title: finding.title,
      explanation: finding.explanation,
      setting: finding.setting,
      current,
      recommended: finding.recommended,
      context: '',
      advice: audience.accountAdvice,
    }
  }

  if (event?.category === 'integrity') {
    if (!INTEGRITY_FINDINGS.has(event.summary)) return null
    let current
    let recommended = 'Verify the reported change against a trusted source before accepting it into an integrity baseline'

    if (event.summary === 'AIDE found differences') {
      if (!Number.isSafeInteger(data.exit_code) || data.exit_code < 1 || data.exit_code > 7) return null
      current = `AIDE reported file differences (exit ${data.exit_code})`
      recommended = 'Review AIDE’s configured output and confirm each change before updating its database on a trusted host'
    } else {
      if (typeof data.path !== 'string' || !data.path || data.path.length > 4096) return null
      current = data.path
      if (event.summary === 'Tracked file changed since baseline') {
        const changes = ['content', 'mode', 'owner']
        if (
          !Array.isArray(data.changes)
          || data.changes.length === 0
          || data.changes.some((change) => !changes.includes(change))
        ) {
          return null
        }
        current = `${data.path} (${data.changes.join(', ')})`
      }
    }

    return {
      title: 'Review file integrity finding',
      explanation: event.summary === 'AIDE found differences'
        ? 'AIDE detected file differences, but SecureWatch stores only the difference code and not the affected paths.'
        : 'The tracked path no longer matches the state recorded in the integrity baseline. This may reflect an expected change or an unauthorized modification.',
      setting: 'File integrity',
      current,
      recommended,
      context: '',
      advice: audience.integrityAdvice,
    }
  }

  if (event?.category === 'auth') {
    if (typeof event.summary !== 'string') return null

    const sshFailure = /^SSH failed logins from (\d{1,3}(?:\.\d{1,3}){3}): ([1-9]\d*)$/.exec(event.summary)
    if (sshFailure) {
      const [, ip, countText] = sshFailure
      if (
        typeof data.ip !== 'string'
        || data.ip !== ip
        || !IPV4_ADDRESS.test(data.ip)
        || !Number.isSafeInteger(data.count)
        || data.count < 1
        || String(data.count) !== countText
      ) {
        return null
      }

      return {
        title: 'Review failed SSH authentication',
        explanation: `SecureWatch counted ${data.count} matching failed-password entries from ${data.ip} in the selected local authentication source. They show failed attempts, not a successful login. Log rotation or the journal time window may limit what the scan sees.`,
        setting: 'SSH authentication records',
        current: `${data.count} failures from ${data.ip}`,
        recommended: 'Correlate surrounding failures with successful logins and expected automation before changing rate limits, access controls, or accounts',
        context: '',
        advice: audience.authAdvice,
      }
    }

    const sudoFailure = /^Sudo authentication failures: ([1-9]\d*)$/.exec(event.summary)
    if (!sudoFailure) return null
    const countText = sudoFailure[1]
    if (
      !Number.isSafeInteger(data.count)
      || data.count < 1
      || String(data.count) !== countText
    ) {
      return null
    }

    return {
      title: 'Review sudo authentication failures',
      explanation: `SecureWatch counted ${data.count} sudo authentication failure entries in the selected local authentication source. This count does not show whether a user later authenticated or which command was run. Log rotation or the journal time window may limit what the scan sees.`,
      setting: 'Sudo authentication records',
      current: `${data.count} failures`,
      recommended: 'Review surrounding sudo and session records to determine whether the failures were expected or tied to a privileged session',
      context: '',
      advice: audience.authAdvice,
    }
  }

  if (event?.category === 'malware') {
    if (typeof event.summary !== 'string') return null
    const warningMatch = /^rkhunter warnings: ([1-9]\d*)$/.exec(event.summary)
    if (!warningMatch) return null
    if (
      !Number.isSafeInteger(data.warnings)
      || data.warnings < 1
      || String(data.warnings) !== warningMatch[1]
    ) {
      return null
    }

    return {
      title: 'Review rootkit scanner warnings',
      explanation: `rkhunter reported ${data.warnings} warning(s). A warning count does not confirm a rootkit, and SecureWatch does not include the individual warning names in this event.`,
      setting: 'rkhunter warnings',
      current: `${data.warnings} warnings`,
      recommended: 'Inspect rkhunter’s detailed log and verify each warning against trusted package and host state before changing files',
      context: '',
      advice: audience.malwareAdvice,
    }
  }

  if (event?.category !== 'ssh') return null

  const setting = String(data.setting || '').toLowerCase()
  if (!Object.prototype.hasOwnProperty.call(SSH_FINDINGS, setting)) return null
  const finding = SSH_FINDINGS[setting]
  if (!finding || !['string', 'number'].includes(typeof data.current)) return null

  const recommended = data.recommended ?? data.recommended_maximum
  if (!['string', 'number'].includes(typeof recommended)) return null

  return {
    ...finding,
    setting,
    current: String(data.current),
    recommended: setting === 'maxauthtries'
      ? `${recommended} or fewer`
      : String(recommended),
    context: typeof data.context === 'string' ? data.context : '',
    advice: audience.sshAdvice,
  }
}
