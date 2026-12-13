import assert from 'node:assert/strict'
import test from 'node:test'
import {summarizeCoverage} from './coverage.js'

test('separates failed, partial, and unavailable Linux audit checks', () => {
  const events = [
    {category: 'audit', summary: 'Audit check failed: check_ports.sh'},
    {category: 'ssh', summary: 'SSH listener port audit limit reached'},
    {category: 'integrity', summary: 'Tracked file could not be verified'},
    {category: 'network', summary: 'Listening port audit unavailable'},
    {category: 'malware', summary: 'rkhunter not installed'},
  ]
  const result = summarizeCoverage(events)

  assert.deepEqual(result.counts, {failed: 1, partial: 2, unavailable: 2})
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
