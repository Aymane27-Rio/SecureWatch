import assert from 'node:assert/strict'
import test from 'node:test'
import {getRemediation} from './remediation.js'

test('SSH findings get guidance from structured setting evidence', () => {
  const guidance = getRemediation({
    category: 'ssh',
    _data: {
      setting: 'passwordauthentication',
      current: 'yes',
      recommended: 'no',
      context: 'root-external-ipv4',
    },
  })

  assert.equal(guidance.setting, 'passwordauthentication')
  assert.equal(guidance.current, 'yes')
  assert.equal(guidance.recommended, 'no')
  assert.equal(guidance.context, 'root-external-ipv4')
  assert.match(guidance.explanation, /guessing and credential reuse/)
})

test('authentication attempt guidance expresses an upper bound', () => {
  const guidance = getRemediation({
    category: 'ssh',
    _data: {setting: 'maxauthtries', current: 8, recommended_maximum: 4},
  })

  assert.equal(guidance.recommended, '4 or fewer')
})

test('persona guidance changes while observed evidence stays the same', () => {
  const event = {
    category: 'ssh',
    _data: {setting: 'permitrootlogin', current: 'yes', recommended: 'no'},
  }
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.equal(standard.current, developer.current)
  assert.equal(developer.recommended, pentester.recommended)
  assert.match(pentester.advice, /Do not change a target/)
})

test('listening-port guidance uses the observed protocol and port without assuming exposure', () => {
  const guidance = getRemediation({
    category: 'network',
    _data: {proto: 'tcp6', port: 8443},
  })

  assert.equal(guidance.setting, 'Listening socket')
  assert.equal(guidance.current, 'TCP6 port 8443')
  assert.match(guidance.explanation, /does not identify its owning process/)
  assert.match(guidance.explanation, /reachable from other hosts/)
  assert.match(guidance.recommended, /trusted interfaces or hosts/)
})

test('listening-port guidance includes a reported IPv6 bind address', () => {
  const guidance = getRemediation({
    category: 'network',
    _data: {proto: 'tcp6', port: 8443, bind_address: '::1', bind_scope: 'loopback'},
  })

  assert.equal(guidance.current, 'TCP6 [::1]:8443')
  assert.match(guidance.explanation, /loopback address/)
  assert.match(guidance.explanation, /forwarding or a proxy/)
})

test('wildcard listeners get scope-specific guidance without claiming reachability', () => {
  const guidance = getRemediation({
    category: 'network',
    _data: {proto: 'tcp', port: 80, bind_address: '0.0.0.0', bind_scope: 'wildcard'},
  })

  assert.equal(guidance.current, 'TCP 0.0.0.0:80')
  assert.match(guidance.explanation, /may accept traffic/)
  assert.match(guidance.explanation, /Firewall and routing still determine reachability/)
})

test('listening-port guidance is tailored to each persona', () => {
  const event = {category: 'network', _data: {proto: 'udp', port: '5353'}}
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.match(standard.advice, /Do not block the port/)
  assert.match(developer.advice, /staging/)
  assert.match(pentester.advice, /authorized scope/)
})

test('firewall findings explain the observed status without claiming protection', () => {
  const cases = [
    ['UFW inactive', 'UFW inactive'],
    ['firewalld inactive', 'firewalld inactive'],
    ['nftables ruleset is empty', 'nftables ruleset empty'],
    [
      'nftables ruleset present; verify that it filters host traffic',
      'nftables rules present',
    ],
    [
      'nftables filter chains detected; review their rules and policies',
      'nftables filter chains detected',
    ],
    ['No supported firewall tool installed', 'No supported firewall tool detected'],
  ]

  for (const [summary, current] of cases) {
    const guidance = getRemediation({category: 'firewall', summary, data: {}})
    assert.equal(guidance.setting, 'Firewall status')
    assert.equal(guidance.current, current)
    assert.match(guidance.recommended, /Review|Confirm|Identify/)
  }

  assert.match(
    getRemediation({
      category: 'firewall',
      summary: 'nftables filter chains detected; review their rules and policies',
      data: {},
    }).explanation,
    /does not evaluate whether their rules and policies provide the intended protection/,
  )
})

test('firewall guidance is tailored to each persona and preserves observed status', () => {
  const event = {category: 'firewall', summary: 'UFW inactive', data: {}}
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.equal(standard.current, developer.current)
  assert.equal(developer.recommended, pentester.recommended)
  assert.match(standard.advice, /recovery options/)
  assert.match(developer.advice, /container networking/)
  assert.match(pentester.advice, /authorized engagement/)
})

test('firewall guidance excludes active status and audit failures', () => {
  for (const summary of [
    'UFW active',
    'nftables ruleset check failed',
    'UFW status check failed',
    '__proto__',
  ]) {
    assert.equal(getRemediation({category: 'firewall', summary, data: {}}), null)
  }
})

test('package update guidance reports supported managers and the observed count', () => {
  const cases = [
    ['apt', 'APT'],
    ['dnf', 'DNF'],
    ['dnf5', 'DNF5'],
    ['zypper', 'Zypper'],
    ['pacman', 'Pacman'],
    ['apk', 'APK'],
  ]

  for (const [manager, label] of cases) {
    const guidance = getRemediation({
      category: 'packages',
      summary: 'Upgradable packages: 4',
      data: {count: 4, manager},
    })
    assert.equal(guidance.setting, 'Package updates')
    assert.equal(guidance.current, `4 available through ${label}`)
    assert.match(guidance.explanation, /does not list package names/)
    assert.match(guidance.explanation, /determine whether updates contain security fixes/)
  }
})

test('package update guidance is tailored to each persona and keeps the evidence fixed', () => {
  const event = {
    category: 'packages',
    data: {count: 2, manager: 'apt'},
  }
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.equal(standard.current, developer.current)
  assert.equal(developer.recommended, pentester.recommended)
  assert.match(standard.advice, /maintenance window/)
  assert.match(developer.advice, /staging/)
  assert.match(pentester.advice, /explicit authorization/)
})

test('package update guidance excludes zero counts and malformed evidence', () => {
  for (const data of [
    {count: 0, manager: 'apt'},
    {count: -1, manager: 'apt'},
    {count: '3', manager: 'apt'},
    {count: 3, manager: 'unknown'},
    {count: 3, manager: '__proto__'},
    {manager: 'apt'},
  ]) {
    assert.equal(getRemediation({category: 'packages', data}), null)
  }
})

test('root-equivalent account guidance explains local UID 0 evidence', () => {
  const unexpected = getRemediation({
    category: 'accounts',
    summary: 'Unexpected UID 0 account detected',
    data: {user: 'service-admin', shell: '/bin/bash', line: 7},
  })
  assert.equal(unexpected.setting, 'Local account UID')
  assert.equal(unexpected.current, 'service-admin (UID 0)')
  assert.match(unexpected.explanation, /root-equivalent privileges/)
  assert.match(unexpected.explanation, /without determining whether they are authorized/)
  assert.match(unexpected.recommended, /approved account process/)

  const missingRoot = getRemediation({
    category: 'accounts',
    summary: 'No root account uses UID 0',
    data: {uid_zero_accounts: 1},
  })
  assert.equal(missingRoot.current, 'Root UID 0 entry not found')
  assert.match(missingRoot.explanation, /does not inspect remote identity sources/)

  const duplicateRoot = getRemediation({
    category: 'accounts',
    summary: 'Multiple root entries use UID 0',
    data: {entries: 2},
  })
  assert.equal(duplicateRoot.current, '2 root entries use UID 0')
  assert.match(duplicateRoot.recommended, /preserving recovery access/)
})

test('account guidance is tailored to each persona while keeping account evidence fixed', () => {
  const event = {
    category: 'accounts',
    summary: 'Unexpected UID 0 account detected',
    data: {user: 'service-admin'},
  }
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.equal(standard.current, developer.current)
  assert.equal(developer.recommended, pentester.recommended)
  assert.match(standard.advice, /recovery access/)
  assert.match(developer.advice, /provisioning configuration/)
  assert.match(pentester.advice, /engagement scope/)
})

test('account guidance excludes clean and incomplete account audits', () => {
  const unsupported = [
    ['Only the root account uses UID 0', {uid_zero_accounts: 1}],
    ['Account database contains invalid entries', {invalid_entries: 1}],
    ['Account database could not be read', {reason: 'permission denied'}],
    ['Unexpected UID 0 account detected', {user: ''}],
    ['Unexpected UID 0 account detected', {user: 'x'.repeat(257)}],
    ['No root account uses UID 0', {uid_zero_accounts: '0'}],
    ['Multiple root entries use UID 0', {entries: 1}],
    ['__proto__', {}],
  ]

  for (const [summary, data] of unsupported) {
    assert.equal(getRemediation({category: 'accounts', summary, data}), null)
  }
})

test('file integrity findings explain the changed evidence and baseline caution', () => {
  const changed = getRemediation({
    category: 'integrity',
    summary: 'Tracked file changed since baseline',
    data: {path: '/etc/ssh/sshd_config', changes: ['content', 'mode']},
  })
  assert.equal(changed.setting, 'File integrity')
  assert.equal(changed.current, '/etc/ssh/sshd_config (content, mode)')
  assert.match(changed.explanation, /expected change or an unauthorized modification/)
  assert.match(changed.recommended, /trusted source/)
  assert.match(changed.recommended, /integrity baseline/)

  for (const summary of [
    'Tracked file is missing',
    'Tracked path was replaced with a symlink',
    'Tracked file is no longer a regular file',
  ]) {
    const guidance = getRemediation({
      category: 'integrity',
      summary,
      data: {path: '/etc/ssh/sshd_config'},
    })
    assert.equal(guidance.current, '/etc/ssh/sshd_config')
    assert.equal(guidance.setting, 'File integrity')
  }
})

test('AIDE difference guidance states what the report omits', () => {
  const guidance = getRemediation({
    category: 'integrity',
    summary: 'AIDE found differences',
    data: {exit_code: 5},
  })
  assert.equal(guidance.current, 'AIDE reported file differences (exit 5)')
  assert.match(guidance.explanation, /not the affected paths/)
  assert.match(guidance.recommended, /confirm each change/)
})

test('integrity guidance is tailored to each persona without changing evidence', () => {
  const event = {
    category: 'integrity',
    summary: 'Tracked file is missing',
    data: {path: '/etc/example.conf'},
  }
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.equal(standard.current, developer.current)
  assert.equal(developer.recommended, pentester.recommended)
  assert.match(standard.advice, /maintenance records/)
  assert.match(developer.advice, /source control/)
  assert.match(pentester.advice, /engagement scope/)
})

test('integrity guidance excludes clean, incomplete, and malformed audits', () => {
  const unsupported = [
    ['No file integrity changes detected', {tracked_files: 4}],
    ['File integrity baseline not initialized', {baseline: '/var/lib/securewatch/state/baseline'}],
    ['File integrity baseline cannot be trusted', {reason: 'unsafe permissions'}],
    ['File integrity baseline belongs to another host', {baseline_host: 'other-host'}],
    ['Tracked file could not be verified', {path: '/etc/example.conf', reason: 'permission denied'}],
    ['AIDE check failed', {exit_code: 18}],
    ['AIDE not installed', {}],
    ['AIDE input database missing', {reason: 'missing_input_database', exit_code: 18}],
    ['Tracked file changed since baseline', {path: '/etc/example.conf', changes: []}],
    ['Tracked file changed since baseline', {path: '/etc/example.conf', changes: ['hash']}],
    ['Tracked file is missing', {path: ''}],
    ['AIDE found differences', {exit_code: 18}],
    ['AIDE found differences', {exit_code: '1'}],
    ['__proto__', {}],
  ]

  for (const [summary, data] of unsupported) {
    assert.equal(getRemediation({category: 'integrity', summary, data}), null)
  }
})

test('listening-port guidance rejects incomplete or malformed socket evidence', () => {
  for (const data of [
    {},
    {proto: 'icmp', port: 53},
    {proto: 'tcp', port: 0},
    {proto: 'tcp', port: 65536},
    {proto: 'tcp', port: 1.5},
    {proto: 'tcp', port: true},
    {proto: 'tcp', port: '22/tcp'},
  ]) {
    assert.equal(getRemediation({category: 'network', _data: data}), null)
  }
  assert.equal(getRemediation(undefined), null)
})

test('guidance is omitted for clean, unsupported, or incomplete events', () => {
  assert.equal(getRemediation({category: 'packages', _data: {}}), null)
  assert.equal(getRemediation({category: 'ssh', _data: {verified_settings: 5}}), null)
  assert.equal(getRemediation({
    category: 'ssh',
    _data: {setting: 'unknownsetting', current: 'yes', recommended: 'no'},
  }), null)
  assert.equal(getRemediation({
    category: 'ssh',
    _data: {setting: '__proto__', current: 'yes', recommended: 'no'},
  }), null)
})

test('authentication guidance explains failed-login and sudo evidence for each persona', () => {
  const sshEvent = {
    category: 'auth',
    summary: 'SSH failed logins from 192.0.2.20: 5',
    data: {ip: '192.0.2.20', count: 5},
  }
  const standard = getRemediation(sshEvent, 'standard')
  const developer = getRemediation(sshEvent, 'developer')
  const pentester = getRemediation(sshEvent, 'pentester')

  assert.equal(standard.setting, 'SSH authentication records')
  assert.equal(standard.current, '5 failures from 192.0.2.20')
  assert.match(standard.explanation, /not a successful login/)
  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.match(standard.advice, /Do not block/)
  assert.match(developer.advice, /centralized authentication/)
  assert.match(pentester.advice, /partial evidence/)

  const sudo = getRemediation({
    category: 'auth',
    summary: 'Sudo authentication failures: 2',
    data: {count: 2},
  })
  assert.equal(sudo.setting, 'Sudo authentication records')
  assert.equal(sudo.current, '2 failures')
  assert.match(sudo.explanation, /which command was run/)
})

test('authentication guidance rejects malformed or mismatched event evidence', () => {
  for (const event of [
    {
      category: 'auth',
      summary: 'SSH failed logins from 999.0.0.1: 5',
      data: {ip: '999.0.0.1', count: 5},
    },
    {
      category: 'auth',
      summary: 'SSH failed logins from 192.0.2.20: 5',
      data: {ip: '192.0.2.21', count: 5},
    },
    {
      category: 'auth',
      summary: 'Sudo authentication failures: 2',
      data: {count: 3},
    },
    {
      category: 'auth',
      summary: 'Sudo authentication failures: 0',
      data: {count: 0},
    },
  ]) {
    assert.equal(getRemediation(event), null)
  }
})

test('rkhunter warning guidance describes the count without claiming infection', () => {
  const event = {
    category: 'malware',
    summary: 'rkhunter warnings: 3',
    data: {warnings: 3},
  }
  const standard = getRemediation(event, 'standard')
  const developer = getRemediation(event, 'developer')
  const pentester = getRemediation(event, 'pentester')

  assert.equal(standard.setting, 'rkhunter warnings')
  assert.equal(standard.current, '3 warnings')
  assert.match(standard.explanation, /does not confirm a rootkit/)
  assert.match(standard.recommended, /detailed log/)
  assert.notEqual(standard.advice, developer.advice)
  assert.notEqual(developer.advice, pentester.advice)
  assert.match(standard.advice, /Do not quarantine or delete files/)
  assert.match(developer.advice, /known-good environment/)
  assert.match(pentester.advice, /explicitly authorized/)
})

test('rkhunter guidance excludes clean, failed, and mismatched results', () => {
  for (const [summary, data] of [
    ['rkhunter warnings: 0', {warnings: 0}],
    ['rkhunter check failed', {exit_code: 1}],
    ['rkhunter warnings: 2', {warnings: 3}],
    ['rkhunter warnings: 1', {warnings: '1'}],
  ]) {
    assert.equal(getRemediation({category: 'malware', summary, data}), null)
  }
})
