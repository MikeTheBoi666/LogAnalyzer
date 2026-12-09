import { apiFetch } from './localApi.js'

// Same-origin API: the existing Vite/Nginx proxy forwards /api to FastAPI.
export async function requestJSON(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController()
  const external = options.signal
  const abort = () => controller.abort()
  if (external?.aborted) abort()
  else external?.addEventListener('abort', abort, { once: true })
  const timer = setTimeout(abort, timeoutMs)
  try {
    const response = await apiFetch(url, { ...options, signal: controller.signal, cache: 'no-store' })
    let data
    try { data = await response.json() } catch { throw new Error(`Risposta API non JSON (HTTP ${response.status})`) }
    if (!response.ok) {
      const detail = data?.detail
      throw new Error(typeof detail === 'string' ? detail : `Errore HTTP ${response.status}${detail ? `: ${JSON.stringify(detail)}` : ''}`)
    }
    return data
  } catch (error) {
    if (error.name === 'AbortError' && !external?.aborted) throw new Error('Timeout API: controlla lo stato prima di riprovare.')
    throw error
  } finally {
    clearTimeout(timer)
    external?.removeEventListener('abort', abort)
  }
}
