import { useState } from 'react'
import App from './App.jsx'
import { apiFetch, setApiToken } from './apiAuth.js'

export default function AuthenticatedApp() {
  const [authenticated, setAuthenticated] = useState(false)
  const [value, setValue] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function login(event) {
    event.preventDefault()
    if (busy) return
    setBusy(true)
    setError('')
    setApiToken(value.trim())
    try {
      const response = await apiFetch('/api/info', { signal: AbortSignal.timeout(8000) })
      if (!response.ok) {
        const body = await response.json()
        throw new Error(body.detail || `HTTP ${response.status}`)
      }
      setAuthenticated(true)
      setValue('')
    } catch (err) {
      setApiToken('')
      setError(err.message || 'Accesso non riuscito')
    } finally {
      setBusy(false)
    }
  }

  if (authenticated) return <>
    <App />
    <footer style={{ padding: '1rem', textAlign: 'center' }}>
      <button type="button" onClick={() => {
        if (!window.confirm('Esci dalla dashboard? Un eventuale monitoraggio attivo non verrà arrestato.')) return
        setApiToken('')
        setAuthenticated(false)
      }}>Esci dalla dashboard</button>
    </footer>
  </>

  return <main>
    <h1>Log Analyzer</h1>
    <section>
      <h2>Accesso amministratore locale</h2>
      <form onSubmit={login}>
        <label htmlFor="api-token">Token API</label>
        <input id="api-token" type="password" autoComplete="off" required value={value}
          onChange={event => setValue(event.target.value)} disabled={busy} />
        <button type="submit" disabled={busy || !value.trim()}>{busy ? 'Verifica...' : 'Accedi'}</button>
      </form>
      {error && <p role="alert">{error}</p>}
    </section>
  </main>
}
