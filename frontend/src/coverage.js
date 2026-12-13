import coverageRules from './coverage-rules.json' with {type: 'json'}

function coverageStatus(event) {
  if (event.category === 'audit' && String(event.summary || '').startsWith('Audit check failed:')) {
    return 'failed'
  }
  const rules = Object.hasOwn(coverageRules, event.category)
    ? coverageRules[event.category]
    : null
  if (!rules) return null
  return ['failed', 'partial', 'unavailable']
    .find((status) => rules[status]?.includes(event.summary)) || null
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
