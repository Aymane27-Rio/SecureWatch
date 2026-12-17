import {readFile} from 'node:fs/promises'
import {test, expect} from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

const latestId = '20261217_121000.fixture'
const olderId = '20261216_121000.fixture'
const sshSummary = 'SSH password authentication is enabled'
const events = Array.from({length: 32}, (_, index) => ({
  ts: '2026-12-17T12:10:00Z',
  host: index === 2 ? `host-${'h'.repeat(180)}` : 'fixture-host',
  category: index === 0 ? 'ssh' : index === 1 ? 'auth' : 'network',
  severity: index === 0 ? 3 : 1,
  summary: index === 0 ? sshSummary : index === 1
    ? 'Authentication log audit unavailable'
    : index === 2 ? `Long unbroken evidence ${'x'.repeat(160)}` : `Fixture listener ${index}`,
  data: index === 0
    ? {setting: 'PasswordAuthentication', current: 'yes', recommended: 'no'}
    : {port: 8000 + index, note: 'Synthetic evidence only'},
}))
const previous = [{...events[0], severity: 2}, {
  ...events[1], category: 'firewall', summary: 'UFW inactive', data: {},
}]
const reports = [
  {report_id: latestId, filename: `events_${latestId}.json`, ts: '2026-12-17T12:10:00Z', total: events.length},
  {report_id: olderId, filename: `events_${olderId}.json`, ts: '2026-12-16T12:10:00Z', total: previous.length},
]

async function mockApi(page, options = {}) {
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== 'http://127.0.0.1:4173') return route.abort()
    if (url.pathname === '/api/reports') {
      return route.fulfill({status: options.historyStatus || 200, json: options.reports ?? reports})
    }
    if (url.pathname === `/api/reports/${latestId}`) {
      if (options.waitForEvents) await options.waitForEvents
      return route.fulfill({status: options.eventsStatus || 200, json: options.events ?? events})
    }
    if (url.pathname === `/api/reports/${olderId}`) return route.fulfill({json: previous})
    return route.continue()
  })
}

async function openReport(page, options) {
  await mockApi(page, options)
  await page.goto('/')
  await expect(page.getByRole('status', {name: 'Event results'})).toContainText('32 matching events')
}

test('keyboard navigation reaches filters, disclosures and persona guidance', async ({page}) => {
  await openReport(page)
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', {name: 'Skip to event explorer'})).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', {name: 'Event explorer'})).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', {name: /Export CSV/})).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', {name: 'View JSON'})).toBeFocused()
  await page.keyboard.press('Tab')
  const search = page.getByRole('searchbox', {name: /Search events/})
  await expect(search).toBeFocused()
  await search.fill('password authentication')
  await expect(page.getByRole('status', {name: 'Event results'})).toContainText('1 matching event')
  const show = page.getByRole('button', {name: `Show details for ${sshSummary}`, exact: true})
  await show.focus()
  await page.keyboard.press('Enter')
  const hide = page.getByRole('button', {name: `Hide details for ${sshSummary}`, exact: true})
  await expect(hide).toHaveAttribute('aria-expanded', 'true')
  const detailsId = await hide.getAttribute('aria-controls')
  await expect(page.locator(`[id="${detailsId}"]`)).toBeVisible()
  await page.getByLabel('Guidance for').selectOption('developer')
  await expect(page.getByLabel('Guidance for')).toHaveValue('developer')
  await hide.focus()
  await page.keyboard.press('Space')
  await expect(page.getByRole('button', {name: `Show details for ${sshSummary}`, exact: true})).toBeFocused()
  await expect(page.getByRole('region', {name: `Details for ${sshSummary}`})).toHaveCount(0)
  await page.getByRole('button', {name: 'Clear search', exact: true}).click()
  await expect(search).toBeFocused()
  await search.fill('no matching fixture')
  await expect(page.getByText('No matching events', {exact: true})).toBeVisible()
  await page.getByRole('button', {name: 'Reset filters', exact: true}).press('Enter')
  await expect(search).toBeFocused()
  await expect(search).toHaveValue('')
})

test('filtering, pagination, report switching and CSV download stay consistent', async ({page}) => {
  await openReport(page)
  await expect(page.locator('.event-row')).toHaveCount(25)
  await page.getByRole('button', {name: 'Next page'}).press('Enter')
  await expect(page.locator('.event-row')).toHaveCount(7)
  await expect(page.getByRole('status', {name: 'Event results'})).toContainText('Page 2 of 2')
  const high = page.getByRole('button', {name: 'High 1', exact: true})
  await high.press('Space')
  await expect(high).toHaveAttribute('aria-pressed', 'true')
  await expect(page.locator('.event-row')).toHaveCount(1)
  const pendingDownload = page.waitForEvent('download')
  await page.getByRole('button', {name: /Export CSV: 1 matching/}).press('Enter')
  const download = await pendingDownload
  expect(download.suggestedFilename()).toBe(`securewatch-${latestId}.csv`)
  const csv = await readFile(await download.path(), 'utf8')
  expect(csv).toContain(sshSummary)
  expect(csv).not.toContain('Fixture listener')
  expect(csv.trim().split('\r\n')).toHaveLength(2)
  const older = page.getByRole('button').filter({hasText: `events_${olderId}.json`})
  await older.press('Enter')
  await expect(older).toHaveAttribute('aria-pressed', 'true')
  await expect(page.locator('.event-row')).toHaveCount(2)
  await expect(page.getByRole('link', {name: 'View JSON'})).toHaveAttribute('href', `/api/reports/${olderId}`)
  await expect(high).toHaveCount(0)
})

for (const width of [320, 375, 1280]) {
  test(`accessible names and contained table scrolling at ${width}px`, async ({page}) => {
    await page.setViewportSize({width, height: 900})
    await openReport(page)
    await expect(page.getByRole('navigation', {name: 'Main navigation'}).getByRole('link', {name: 'Scan reports'})).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
    const table = page.getByRole('region', {name: 'Security events', exact: true})
    await table.focus()
    await expect(table).toBeFocused()
    if (width < 600) {
      expect(await table.evaluate(el => el.scrollWidth)).toBeGreaterThan(await table.evaluate(el => el.clientWidth))
      await page.keyboard.press('ArrowRight')
      await expect.poll(() => table.evaluate(el => el.scrollLeft)).toBeGreaterThan(0)
    }
    await page.getByRole('button', {name: `Show details for ${sshSummary}`, exact: true}).press('Enter')
    if (width < 600) {
      const viewport = await table.boundingBox()
      const details = await page.getByRole('region', {name: `Details for ${sshSummary}`}).boundingBox()
      expect(details.x).toBeGreaterThanOrEqual(viewport.x - 1)
      expect(details.x + details.width).toBeLessThanOrEqual(viewport.x + viewport.width + 1)
    }
    const audit = await new AxeBuilder({page}).analyze()
    expect(audit.violations.map(({id, nodes}) => ({id, targets: nodes.map(node => node.target)}))).toEqual([])
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
  })
}

test('loading and failed events never appear as a clean zero-event scan', async ({page}) => {
  let release
  const waitForEvents = new Promise(resolve => { release = resolve })
  await mockApi(page, {waitForEvents, eventsStatus: 503})
  await page.goto('/')
  await expect(page.getByText('Loading report events', {exact: true})).toBeVisible()
  await expect(page.getByRole('button', {name: /Export CSV/})).toBeDisabled()
  release()
  await expect(page.getByText('Could not load events', {exact: true})).toBeVisible()
  await expect(page.getByRole('status', {name: 'Event results'})).toContainText('unavailable')
  await expect(page.locator('.summary-card').filter({hasText: 'HIGH SEVERITY'}).locator('.summary-value')).toHaveText('—')
  await expect(page.locator('.coverage-panel')).toHaveCount(0)
})

test('empty history and unavailable history have distinct readable states', async ({page}) => {
  await mockApi(page, {reports: []})
  await page.goto('/')
  await expect(page.getByText('No reports yet', {exact: true})).toBeVisible()
  await expect(page.getByText('Select a scan report', {exact: true})).toBeVisible()
  await page.unrouteAll({behavior: 'wait'})
  await mockApi(page, {historyStatus: 503})
  await page.reload()
  await expect(page.getByRole('alert')).toContainText('Reports unavailable')
  await expect(page.getByText('Report history unavailable', {exact: true})).toBeVisible()
  await expect(page.locator('.summary-card').filter({hasText: 'REPORT HISTORY'}).locator('.summary-value')).toHaveText('—')
})

test('a valid empty report has zero counts and an explicit empty state', async ({page}) => {
  await mockApi(page, {reports: [{...reports[0], total: 0}], events: []})
  await page.goto('/')
  await expect(page.getByText('No events in this scan', {exact: true})).toBeVisible()
  await expect(page.getByRole('status', {name: 'Event results'})).toContainText('0 matching events')
  await expect(page.locator('.summary-card').filter({hasText: 'HIGH SEVERITY'}).locator('.summary-value')).toHaveText('0')
})
