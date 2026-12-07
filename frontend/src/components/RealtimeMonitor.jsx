import { useEffect, useState } from 'react'
import AlertsList from './AlertsList'
import LogsTable from './LogsTable'

export default function RealtimeMonitor({ localSubnets, onSubnetsChange, onHistoryUpdated }) {
  const [networkInterface, setNetworkInterface] = useState('eth0')
  const [enableBr004, setEnableBr004] = useState(false)

  const [rtState, setRtState] = useState(null)
  const [uiError, setUiError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [saveMessage, setSaveMessage] = useState('')

  async function fetchStatus() {
    try {
      const res = await fetch('/api/realtime/status')
      if (res.ok) {
        const data = await res.json()
        setRtState(data)
      }
    } catch {
      // Ignora errori transitori durante il polling
    }
  }

  useEffect(() => {
    fetchStatus()
  }, [])

  const isRunning = Boolean(rtState?.running)

  useEffect(() => {
    if (!isRunning) return undefined
    const timer = setInterval(fetchStatus, 1500)
    return () => clearInterval(timer)
  }, [isRunning])

  async function handleStart(e) {
    e.preventDefault()
    setUiError('')
    setSaveMessage('')

    if (!localSubnets || !localSubnets.trim()) {
      setUiError('Inserisci almeno una subnet locale in formato CIDR (es. 172.19.0.0/16).')
      return
    }

    setIsSubmitting(true)
    try {
      const formData = new FormData()
      formData.append('mode', 'zeek_live')
      formData.append('local_subnets', localSubnets.trim())
      formData.append('interface', networkInterface.trim() || 'eth0')
      formData.append('enable_br004', enableBr004 ? 'true' : 'false')

      const res = await fetch('/api/realtime/start', {
        method: 'POST',
        body: formData,
      })
      const data = await res.json()
      if (!res.ok) {
        throw new Error(data.detail || 'Impossibile avviare il monitoraggio real-time.')
      }
      setRtState(data)
    } catch (err) {
      setUiError(err.message || 'Errore di comunicazione con il backend.')
    } finally {
      setIsSubmitting(false)
    }
  }

  async function handleStop() {
    setIsSubmitting(true)
    setUiError('')
    try {
      const res = await fetch('/api/realtime/stop?flush=true', { method: 'POST' })
      const data = await res.json()
      if (!res.ok) {
        throw new Error(data.detail || 'Errore durante l’arresto della sessione.')
      }
      setRtState(data)
    } catch (err) {
      setUiError(err.message || 'Errore durante l’arresto.')
    } finally {
      setIsSubmitting(false)
    }
  }

  async function salvaAlertLive() {
    const liveAlerts = rtState?.alerts || []
    if (liveAlerts.length === 0) return

    setSaveMessage('Salvataggio alert su PostgreSQL in corso...')
    try {
      const res = await fetch('/api/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          logs: [],
          alerts: liveAlerts,
        }),
      })
      const data = await res.json()
      if (!res.ok) {
        throw new Error(data.detail || 'Errore durante il salvataggio degli alert.')
      }
      if (onHistoryUpdated) {
        onHistoryUpdated(data.logs || [], data.alerts || [])
      }
      setSaveMessage(`Salvati ${liveAlerts.length} alert ibridi su PostgreSQL.`)
    } catch (err) {
      setSaveMessage(`Errore: ${err.message}`)
    }
  }

  const stats = rtState?.statistics || {}
  const liveAlerts = rtState?.alerts || []
  const recentEvents = rtState?.recent_events || []
  const hasSessionData = Boolean(rtState && rtState.mode !== 'idle')

  return (
    <section>
      <h2>Monitoraggio Real-Time — Cattura diretta rete Docker</h2>

      <form className="subnet-box" onSubmit={handleStart}>
        <label htmlFor="rt-subnet-input">
          <strong>Subnet locali monitorate (CIDR):</strong>
        </label>
        <input
          id="rt-subnet-input"
          type="text"
          className="subnet-input"
          value={localSubnets}
          disabled={isRunning}
          onChange={(e) => {
            setUiError('')
            onSubnetsChange(e.target.value)
          }}
          placeholder="es. 172.19.0.0/16"
        />
        <small className="subnet-hint">
          Docker assegna una subnet diversa su ogni PC. Per scoprire la tua, esegui nel terminale del progetto:{' '}
          <code>docker compose exec backend hostname -I</code> (es. se restituisce <code>172.19.0.3</code>, inserisci{' '}
          <code>172.19.0.0/16</code>).
        </small>

        <label htmlFor="rt-iface">
          <strong>Interfaccia di rete container:</strong>
        </label>
        <input
          id="rt-iface"
          type="text"
          className="subnet-input"
          value={networkInterface}
          disabled={isRunning}
          onChange={(e) => setNetworkInterface(e.target.value)}
          placeholder="eth0"
        />
        <small className="subnet-hint">
          Esegue <code>zeek -C -i {networkInterface || 'eth0'} LogAscii::use_json=T</code> e analizza il traffico Docker su finestre da 60 secondi.
        </small>

        <label className="checkbox-inline">
          <input
            type="checkbox"
            checked={enableBr004}
            disabled={isRunning}
            onChange={(e) => setEnableBr004(e.target.checked)}
          />{' '}
          Abilita regola comportamentale estesa BR-004
        </label>

        <div className="save-bar">
          {!isRunning ? (
            <button type="submit" className="upload-btn" disabled={isSubmitting}>
              {isSubmitting ? 'Avvio in corso...' : 'Avvia cattura live Docker'}
            </button>
          ) : (
            <button type="button" className="stop-btn" disabled={isSubmitting} onClick={handleStop}>
              {isSubmitting ? 'Chiusura finestra...' : 'Termina monitoraggio e analizza'}
            </button>
          )}
        </div>
      </form>

      {uiError && <p className="error-msg">{uiError}</p>}
      {rtState?.error && <p className="error-msg">{rtState.error}</p>}

      {hasSessionData && (
        <div className="info-box">
          <strong>Stato sessione:</strong>{' '}
          {isRunning ? 'IN ESECUZIONE (aggiornamento live ogni 1,5s)' : 'TERMINATA'}
          {rtState.source_label && <> · <strong>Sorgente:</strong> {rtState.source_label}</>}
          <br />
          <strong>Eventi ingeriti:</strong> {stats.valid_events ?? 0} validi ({stats.accepted ?? 0} accettati,{' '}
          {stats.late ?? 0} in ritardo, {stats.invalid_rows ?? 0} non validi)
          <br />
          <strong>Finestre temporali (60s):</strong> {stats.closed_windows ?? 0} chiuse ·{' '}
          {stats.open_windows ?? 0} aperte ({stats.buffered_events ?? 0} eventi in buffer)
          <br />
          <strong>Rilevamento ibrido (v3 + regole):</strong> {liveAlerts.length} alert rilevati
        </div>
      )}

      <AlertsList alerts={liveAlerts} />

      {hasSessionData && !isRunning && liveAlerts.length === 0 && (
        <p className="subnet-hint">
          Nessun alert rilevato in questa sessione: il pulsante di salvataggio su PostgreSQL compare solo in presenza di anomalie.
        </p>
      )}

      {liveAlerts.length > 0 && (
        <div className="save-bar">
          <button type="button" className="upload-btn" onClick={salvaAlertLive}>
            Salva alert real-time su PostgreSQL ({liveAlerts.length})
          </button>
          {saveMessage && <span className="save-msg">{saveMessage}</span>}
        </div>
      )}

      <LogsTable logs={recentEvents} title="Ultimi eventi osservati in tempo reale" />
    </section>
  )
}