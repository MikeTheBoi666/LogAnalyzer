import { test } from 'node:test'
import assert from 'node:assert/strict'
import { requestJSON } from '../src/realtimeApi.js'

test('returns JSON on success', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('{"running":true}'))
  assert.deepEqual(await requestJSON('/api/realtime/status'), { running: true })
})
test('preserves API error message', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('{"detail":"Sessione già attiva"}', { status: 409 }))
  await assert.rejects(requestJSON('/api/realtime/start'), /Sessione già attiva/)
})
test('does not swallow proxy/non-JSON failure', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('Bad Gateway', { status: 502 }))
  await assert.rejects(requestJSON('/api/realtime/status'), /HTTP 502/)
})
test('request times out', async (t) => {
  t.mock.method(globalThis, 'fetch', async (_, opts) => new Promise((resolve, reject) => {
    opts.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })
  }))
  await assert.rejects(requestJSON('/api/realtime/status', {}, 10), /Timeout API/)
})
test('external cancellation aborts pending request', async (t) => {
  t.mock.method(globalThis, 'fetch', async (_, opts) => new Promise((resolve, reject) => {
    opts.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })
  }))
  const controller = new AbortController()
  const result = requestJSON('/api/realtime/status', { signal: controller.signal })
  controller.abort()
  await assert.rejects(result, { name: 'AbortError' })
})

test('adds local token without losing collector headers', async (t) => {
  const { setApiToken } = await import('../src/apiAuth.js')
  setApiToken('test-token')
  t.after(() => setApiToken(''))
  t.mock.method(globalThis, 'fetch', async (_, opts) => {
    assert.equal(opts.headers.get('X-API-Token'), 'test-token')
    assert.equal(opts.headers.get('X-Local-Capture'), '1')
    return new Response('{"running":true}')
  })
  await requestJSON('/api/realtime/start', { headers: { 'X-Local-Capture': '1' } })
})
