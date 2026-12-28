// Test facoltativo dal frontend con l'app avviata su localhost:5173.
// npm install --no-save --package-lock=false playwright
// npx playwright install chromium
// node --test e2e/pagination.cjs
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { chromium } = require('playwright')

test('la pagina dei record segue la sessione, non il polling', async (t) => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH })
  t.after(() => browser.close())
  const page = await browser.newPage()
  page.setDefaultTimeout(5000)
  let session = 'a'
  let latest = 251
  let running = true
  let poll = 0
  let saved

  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url())
    if (url.pathname === '/api/logs' && route.request().method() === 'POST') {
      saved = route.request().postDataJSON()
      return route.fulfill({ json: { inserted_logs: 1 } })
    }
    if (url.pathname !== '/api/realtime/status') return route.fulfill({ json: {} })
    const params = url.searchParams
    const same = params.get('events_session') === session
    const until = same ? Number(params.get('events_until')) : latest
    const number = same ? Number(params.get('events_page')) : 1
    const last = until - 50 * (number - 1)
    const rows = Array.from({ length: Math.min(last, 50) }, (_, i) => ({
      id: session + (last - i), sequence: last - i, timestamp: 'record-' + (last - i),
    }))
    return route.fulfill({ json: {
      session_id: session, running, source_label: 'poll-' + (++poll),
      event_page: { rows, number, until, total: latest, size: 50 },
    } })
  })

  await page.goto(process.env.APP_URL || 'http://127.0.0.1:5173')
  await page.getByRole('button', { name: 'Monitoraggio Real-Time' }).click()
  const bar = page.locator('.pagination-bar')
  const current = bar.locator('strong').first()
  const waitForPoll = () => page.getByText('poll-' + (poll + 1), { exact: false }).waitFor()
  const checkbox = (n) => page.getByText('record-' + n, { exact: true })
    .locator('..').getByRole('checkbox')
  await bar.getByText('Successiva').click()
  await checkbox(201).waitFor()
  await waitForPoll()
  assert.equal(await current.innerText(), '2', 'stessi dati')
  await checkbox(201).uncheck()
  latest += 123
  await page.getByText('Nuove connessioni fuori dalla selezione: 123').waitFor()
  assert.equal(await current.innerText(), '2', 'nuovi record')
  assert.equal(await checkbox(201).isChecked(), false)
  await bar.getByLabel('Numero pagina').fill('4')
  await bar.getByText('Vai', { exact: true }).click()
  await checkbox(101).waitFor()
  assert.equal(await current.innerText(), '4')
  await bar.getByText('Più vecchie').click()
  await checkbox(1).waitFor()
  assert.equal(await current.innerText(), '6')
  await page.getByText('Seleziona tutti (251)', { exact: true }).click()
  await page.getByText('Deseleziona tutti').click()
  await checkbox(1).check()
  await bar.getByText('Precedente').click()
  await checkbox(51).waitFor()
  await page.getByText('Salva selezionati (1 log)').click()
  await page.getByText(/Salvataggio completato/).waitFor()
  assert.deepEqual(saved.realtime, { session_id: 'a', through: 251, excluded_through: 251, toggled: [1] })
  await page.getByText('Mostra le nuove connessioni').click()
  await checkbox(374).waitFor()
  assert.equal(await current.innerText(), '1')
  await bar.getByText('Successiva').click()
  await checkbox(324).waitFor()
  running = false
  await waitForPoll()
  assert.equal(await current.innerText(), '2', 'stessa sessione arrestata')
  running = true
  session = 'b'
  await checkbox(374).waitFor()
  assert.equal(await current.innerText(), '1', 'nuova sessione')
})

test('batch e storico consentono di sfogliare i record e un nuovo file riparte da pagina 1', async (t) => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH })
  t.after(() => browser.close())
  const page = await browser.newPage()
  page.setDefaultTimeout(5000)
  let batch = 0
  await page.route('**/api/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/health') return route.fulfill({ json: { database: 'ok' } })
    const label = path === '/api/logs' ? 'storico' : 'batch-' + (++batch)
    const logs = Array.from({ length: 101 }, (_, i) => ({ id: i, timestamp: label + '-' + (i + 1) }))
    return route.fulfill({ json: { logs, alerts: [] } })
  })

  await page.goto(process.env.APP_URL || 'http://127.0.0.1:5173')
  const upload = () => page.locator('input[type=file]').setInputFiles({
    name: 'conn.log', mimeType: 'text/plain', buffer: Buffer.from('{}\n'),
  })
  const bar = page.locator('.pagination-bar')
  await upload()
  await bar.getByText('Successiva').click()
  await bar.getByText('Successiva').click()
  await page.getByText('batch-1-101', { exact: true }).waitFor()
  await upload()
  await page.getByText('batch-2-1', { exact: true }).waitFor()
  await page.getByRole('button', { name: /Storico salvati/ }).click()
  await bar.getByText('Successiva').click()
  await page.getByText('storico-51', { exact: true }).waitFor()
  await bar.getByText('Precedente').click()
  await page.getByText('storico-1', { exact: true }).waitFor()
})
