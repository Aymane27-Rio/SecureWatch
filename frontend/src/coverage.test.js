import assert from 'node:assert/strict'
import test from 'node:test'
import {summarizeCoverage} from './coverage.js'
import coverageRules from './coverage-rules.json' with {type: 'json'}

test('separates failed, partial, and unavailable Linux audit checks', () => {
  const events = [
    {category: 'audit', summary: 'Audit check failed: check_ports.sh'},
    {category: 'ssh', summary: 'SSH listener port audit limit reached'},
    {category: 'integrity', summary: 'Tracked file could not be verified'},
    {category: 'network', summary: 'Listening port audit unavailable'},
    {category: 'malware', summary: 'rkhunter not installed'},
    {category: 'integrity', summary: 'AIDE input database missing'},
  ]
  const result = summarizeCoverage(events)

  assert.deepEqual(result.counts, {failed: 1, partial: 2, unavailable: 3})
  assert.deepEqual(result.issues.map((item) => item.event), events)
})

test('security findings do not become coverage gaps', () => {
  const result = summarizeCoverage([
    {category: 'integrity', summary: 'Tracked file is missing'},
    {category: 'integrity', summary: 'AIDE found differences'},
    {category: 'firewall', summary: 'UFW inactive'},
    {category: 'ssh', summary: 'SSH permits root login'},
    {category: 'network', summary: 'Listening port'},
  ])

  assert.deepEqual(result.counts, {failed: 0, partial: 0, unavailable: 0})
  assert.deepEqual(result.issues, [])
})

test('recognizes check failures across audit modules', () => {
  const result = summarizeCoverage([
    {category: 'packages', summary: 'Package update check failed'},
    {category: 'firewall', summary: 'nftables ruleset check failed'},
    {category: 'ssh', summary: 'OpenSSH context inspection timed out'},
    {category: 'integrity', summary: 'File integrity baseline cannot be trusted'},
  ])

  assert.equal(result.counts.failed, 4)
})

test('missing authentication logs are unavailable while completed parsing is not a gap', () => {
  const missing = {category: 'auth', summary: 'Authentication log audit unavailable'}
  const result = summarizeCoverage([
    missing,
    {category: 'auth', summary: 'Authentication log audit completed'},
    {category: 'auth', summary: 'SSH failed logins from 192.0.2.8: 5'},
    {category: 'audit', summary: 'Audit check failed: log_parser.py'},
  ])
  assert.deepEqual(result.counts, {failed: 1, partial: 0, unavailable: 1})
  assert.equal(result.issues[0].event, missing)
})

test('journal entry limits are partial coverage', () => {
  const result = summarizeCoverage([
    {category: 'auth', summary: 'Authentication journal audit partial'},
    {category: 'auth', summary: 'Authentication journal audit completed'},
  ])
  assert.deepEqual(result.counts, {failed: 0, partial: 1, unavailable: 0})
})

test('accounts and total SSH time-budget failures have explicit coverage classifications', () => {
  const result = summarizeCoverage([
    {category: 'accounts', summary: 'Account database could not be read'},
    {category: 'accounts', summary: 'Account database exceeds the size limit'},
    {category: 'accounts', summary: 'Account database exceeds the entry limit'},
    {category: 'accounts', summary: 'Account database contains invalid entries'},
    {category: 'ssh', summary: 'OpenSSH context inspection exceeded its time budget'},
    {category: 'accounts', summary: 'Unexpected UID 0 account detected'},
  ])
  assert.deepEqual(result.counts, {failed: 2, partial: 3, unavailable: 0})
})

test('every registry entry maps to its declared status', () => {
  for (const [category, statuses] of Object.entries(coverageRules)) {
    for (const [status, summaries] of Object.entries(statuses)) {
      for (const summary of summaries) {
        const {issues} = summarizeCoverage([{category, summary}])
        assert.equal(issues.length, 1)
        assert.equal(issues[0].status, status)
      }
    }
  }
})
