const COVERAGE_RULES = {
  auth: {unavailable: new Set(['Authentication log audit unavailable'])},
  ssh: {
    failed: new Set([
      'OpenSSH settings inspection failed',
      'OpenSSH context inspection timed out',
    ]),
    partial: new Set([
      'SSH hardening settings could not be fully verified',
      'Some SSH listener ports could not be verified',
      'SSH listener ports could not be determined',
      'SSH listener port audit limit reached',
    ]),
    unavailable: new Set([
      'OpenSSH server is not installed; SSH settings were not audited',
    ]),
  },
  integrity: {
    failed: new Set([
      'AIDE check failed',
      'File integrity baseline cannot be trusted',
    ]),
    partial: new Set([
      'File integrity baseline belongs to another host',
      'Tracked file could not be verified',
    ]),
    unavailable: new Set([
      'AIDE not installed',
      'File integrity baseline not initialized',
    ]),
  },
  network: {unavailable: new Set(['Listening port audit unavailable'])},
  malware: {
    failed: new Set(['rkhunter check failed']),
    unavailable: new Set(['rkhunter not installed']),
  },
  packages: {
    failed: new Set(['Package update check failed']),
    unavailable: new Set(['No supported package manager found']),
  },
  firewall: {
    failed: new Set(['nftables ruleset check failed', 'UFW status check failed']),
    unavailable: new Set(['No supported firewall tool installed']),
  },
}

function coverageStatus(event) {
  if (event.category === 'audit' && String(event.summary || '').startsWith('Audit check failed:')) {
    return 'failed'
  }
  const rules = Object.hasOwn(COVERAGE_RULES, event.category)
    ? COVERAGE_RULES[event.category]
    : null
  if (!rules) return null
  return ['failed', 'partial', 'unavailable']
    .find((status) => rules[status]?.has(event.summary)) || null
}

export function summarizeCoverage(events) {
  const counts = {failed: 0, partial: 0, unavailable: 0}
  const issues = []
  for (const event of events) {
    const status = coverageStatus(event)
    if (!status) continue
    counts[status] += 1
    issues.push({event, status})
  }
  return {counts, issues}
}
