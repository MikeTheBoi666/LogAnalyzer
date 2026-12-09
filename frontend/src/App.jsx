import { useEffect, useRef, useState } from 'react'
import { apiFetch } from './localApi.js'
import FileUpload from './components/FileUpload'
import AlertsList from './components/AlertsList'
import LogsTable from './components/LogsTable'
import RealtimeMonitor from './components/RealtimeMonitor'

export default function App() {
  const [status, setStatus] = useState('verifica in corso')
  const [activeTab, setActiveTab] = useState('analisi')

  // Configurazione subnet locali monitorate (modificabile dall'utente)
  const [localSubnets, setLocalSubnets] = useState('192.168.1.0/24')

  // Dati della sessione batch corrente
  const [fileName, setFileName] = useState('')
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [analysisError, setAnalysisError] = useState('')
  const [analysisSummary, setAnalysisSummary] = useState(null)
  const [logs, setLogs] = useState([])
  const [alerts, setAlerts] = useState([])
  const [selectedIds, setSelectedIds] = useState([])
  const [saveAlerts, setSaveAlerts] = useState(false)
  const [saveMessage, setSaveMessage] = useState('')

  // Dati salvati su PostgreSQL
  const [savedLogs, setSavedLogs] = useState([])
  const [savedAlerts, setSavedAlerts] = useState([])
  const [isDeletingHistory, setIsDeletingHistory] = useState(false)
  const [historyMessage, setHistoryMessage] = useState('')

  // Controllo richieste concorrenti per evitare sovrascritture da risposte tardive
  const activeRequestIdRef = useRef(0)
  const abortControllerRef = useRef(null)

  useEffect(() => {
    apiFetch('/api/health')
      .then((response) => {
        if (!response.ok) throw new Error('API/database non pronti')
        return response.json()
      })
      .then((data) => {
        setStatus(`API attiva · database ${data.database}`)
        return apiFetch('/api/logs')
      })
      .then((res) => (res && res.ok ? res.json() : null))
      .then((history) => {
        if (history) {
          setSavedLogs(history.logs || [])
          setSavedAlerts(history.alerts || [])
        }
      })
      .catch(() => setStatus('API o database non disponibili: avvia Docker Compose'))

    return () => {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort()
      }
    }
  }, [])

  async function handleFileSelected(file) {
    const requestId = ++activeRequestIdRef.current
    if (abortControllerRef.current) {
      abortControllerRef.current.abort()
      abortControllerRef.current = null
    }

    // Pulisce immediatamente i risultati della sessione precedente
    setFileName(file.name)
    setAnalysisError('')
    setAnalysisSummary(null)
    setLogs([])
    setAlerts([])
    setSelectedIds([])
    setSaveAlerts(false)
    setSaveMessage('')

    if (!localSubnets.trim()) {
      setIsAnalyzing(false)
      setAnalysisError('Inserisci almeno una subnet locale valida prima di caricare il file (es. 192.168.1.0/24).')
      return
    }

    const controller = new AbortController()
    abortControllerRef.current = controller
    setIsAnalyzing(true)

    const formData = new FormData()
    formData.append('file', file)
    formData.append('local_subnets', localSubnets.trim())

    try {
      const response = await apiFetch('/api/analyze', {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      })

      const data = await response.json()
      if (requestId !== activeRequestIdRef.current) return

      if (!response.ok) {
        throw new Error(data.detail || 'Errore durante l’analisi del file')
      }

      const nuoviLog = data.logs || []
      const nuoviAvvisi = data.alerts || []

      setLogs(nuoviLog)
      setAlerts(nuoviAvvisi)
      setAnalysisSummary(data.summary || null)
      setSelectedIds(nuoviLog.map((riga) => riga.id))
    } catch (err) {
      if (err?.name === 'AbortError' || requestId !== activeRequestIdRef.current) {
        return
      }
      setLogs([])
      setAlerts([])
      setSelectedIds([])
      setAnalysisSummary(null)
      setAnalysisError(err.message || 'Errore di comunicazione con il backend')
    } finally {
      if (requestId === activeRequestIdRef.current) {
        setIsAnalyzing(false)
        abortControllerRef.current = null
      }
    }
  }

  function toggleSelezione(id) {
    if (selectedIds.includes(id)) {
      setSelectedIds(selectedIds.filter((item) => item !== id))
    } else {
      setSelectedIds([...selectedIds, id])
    }
  }

  function toggleSelezionaTutti() {
    if (selectedIds.length === logs.length) {
      setSelectedIds([])
    } else {
      setSelectedIds(logs.map((riga) => riga.id))
    }
  }

  async function salvaSelezionati() {
    if (isAnalyzing) return
    const selected = new Set(selectedIds)
    const logScelti = logs.filter((riga) => selected.has(riga.id))
    if (logScelti.length === 0 && !(saveAlerts && alerts.length)) return

    setSaveMessage('Salvataggio in corso...')
    setHistoryMessage('')

    try {
      const response = await apiFetch('/api/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          logs: logScelti,
          alerts: saveAlerts ? alerts : [],
        }),
      })

      const data = await response.json()
      if (!response.ok) {
        throw new Error(data.detail || 'Errore durante il salvataggio nel database')
      }

      setSavedLogs(data.logs || [])
      setSavedAlerts(data.alerts || [])

      setSaveMessage(`Salvataggio completato: ${data.inserted_logs} nuovi log.${saveAlerts ? ' Alert inclusi nella richiesta.' : ' Nessun alert inviato.'}`)
    } catch (err) {
      setSaveMessage(`Errore: ${err.message}`)
    }
  }

  async function eliminaStorico() {
    if (isDeletingHistory) return
    const conferma = window.confirm(
      'Vuoi eliminare definitivamente tutti i log e gli alert salvati su PostgreSQL?'
    )
    if (!conferma) return

    setIsDeletingHistory(true)
    setHistoryMessage('Eliminazione storico su PostgreSQL in corso...')

    try {
      const response = await apiFetch('/api/logs', { method: 'DELETE' })
      const data = await response.json()
      if (!response.ok) {
        throw new Error(data.detail || 'Errore durante l’eliminazione dello storico')
      }

      setSavedLogs(data.logs || [])
      setSavedAlerts(data.alerts || [])
      setHistoryMessage('Storico eliminato definitivamente da PostgreSQL.')
    } catch (err) {
      setHistoryMessage(`Errore: ${err.message}`)
    } finally {
      setIsDeletingHistory(false)
    }
  }

  const hostMlStats = analysisSummary?.ml_statistics?.['host-outbound']
  const netMlStats = analysisSummary?.ml_statistics?.network
  const hasSavedHistory = savedLogs.length > 0 || savedAlerts.length > 0

  return (
    <main>
      <small>Group 39 · Analisi Multi-Host & Network-Level</small>
      <h1>Log Analyzer</h1>
      <p>Webapp per l'analisi del traffico di rete multi-host e correlazione ibrida degli avvisi</p>

      <section>
        <h2>Stato dei servizi</h2>
        <p>{status}</p>
      </section>

      <nav className="tabs">
        <button
          type="button"
          className={activeTab === 'analisi' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('analisi')}
        >
          Nuova analisi (Batch)
        </button>

        <button
          type="button"
          className={activeTab === 'realtime' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('realtime')}
        >
          Monitoraggio Real-Time
        </button>

        <button
          type="button"
          className={activeTab === 'storico' ? 'tab active' : 'tab'}
          onClick={() => {
            setHistoryMessage('')
            setActiveTab('storico')
          }}
        >
          Storico salvati ({savedLogs.length + savedAlerts.length})
        </button>
      </nav>

      {activeTab === 'analisi' && (
        <>
          <FileUpload
            localSubnets={localSubnets}
            onSubnetsChange={setLocalSubnets}
            onFileSelected={handleFileSelected}
          />

          {fileName && (
            <p>
              File selezionato: <strong>{fileName}</strong>
              {isAnalyzing && ' · Conversione/analisi multi-host e ML in corso...'}
            </p>
          )}

          {analysisError && <p className="error-msg">{analysisError}</p>}

          {analysisSummary && (
            <div className="info-box">
              <strong>Subnet monitorate:</strong> {(analysisSummary.local_subnets || []).join(', ')}
              <br />
              <strong>Sorgenti rilevate:</strong> Connessioni (disponibili) · DNS e HTTP (non presenti — l'assenza di sorgenti opzionali non è un errore)
              <br />
              <strong>Eventi e finestre (60s):</strong> {analysisSummary.valid_events} eventi validi ·{' '}
              {analysisSummary.discarded_rows} righe scartate ·{' '}
              {analysisSummary.network_windows} finestre network ·{' '}
              {analysisSummary.host_windows} finestre host ({analysisSummary.host_outbound_windows} outbound)
              <br />
              <strong>Rilevamento e correlazione:</strong>{' '}
              {analysisSummary.behavioral_alerts} alert regole + {analysisSummary.ml_alerts} alert ML →{' '}
              <strong>{analysisSummary.hybrid_events} eventi ibridi correlati</strong> ({analysisSummary.correlated_alert_references} evidenze)
              {hostMlStats && netMlStats && (
                <>
                  <br />
                  <strong>Modelli Isolation Forest:</strong>{' '}
                  Host-outbound ({hostMlStats.analyzed_windows}/{hostMlStats.input_windows} finestre, {hostMlStats.alerts} alert) ·{' '}
                  Network ({netMlStats.analyzed_windows}/{netMlStats.input_windows} finestre, {netMlStats.alerts} alert)
                </>
              )}
              <br />
              <small>
                Nota ambito: l'analisi ispeziona il traffico visibile nel file Zeek o nella cattura Wireshark pertinente alle subnet dichiarate.
              </small>
            </div>
          )}

          <AlertsList alerts={alerts} />

          <LogsTable
            logs={logs}
            selectedIds={selectedIds}
            onToggleSelect={toggleSelezione}
            onToggleSelectAll={toggleSelezionaTutti}
          />

          {(logs.length > 0 || alerts.length > 0) && (
            <div className="save-bar">
              <label className="checkbox-inline">
                <input type="checkbox" checked={saveAlerts} disabled={isAnalyzing || alerts.length === 0} onChange={(e) => setSaveAlerts(e.target.checked)} />
                Includi tutti gli alert disponibili
              </label>
              <button
                type="button"
                className="upload-btn"
                disabled={isAnalyzing || (selectedIds.length === 0 && !(saveAlerts && alerts.length))}
                onClick={salvaSelezionati}
              >
                Salva selezionati ({selectedIds.length} log{saveAlerts ? ` + ${alerts.length} alert` : ''})
              </button>
              {saveMessage && <span className="save-msg">{saveMessage}</span>}
            </div>
          )}
        </>
      )}

      {activeTab === 'realtime' && (
        <RealtimeMonitor
          localSubnets={localSubnets}
          onSubnetsChange={setLocalSubnets}
          onHistoryUpdated={(newLogs, newAlerts) => {
            setSavedLogs(newLogs)
            setSavedAlerts(newAlerts)
            setHistoryMessage('')
          }}
        />
      )}

      {activeTab === 'storico' && (
        <>
          <div className="save-bar">
            <button
              type="button"
              className="stop-btn"
              disabled={!hasSavedHistory || isDeletingHistory}
              onClick={eliminaStorico}
            >
              {isDeletingHistory
                ? 'Eliminazione in corso...'
                : `Elimina storico su PostgreSQL (${savedLogs.length} log · ${savedAlerts.length} alert)`}
            </button>
            {historyMessage && <span className="save-msg">{historyMessage}</span>}
          </div>

          <AlertsList alerts={savedAlerts} />
          <LogsTable logs={savedLogs} title="Record salvati nel database PostgreSQL" />
        </>
      )}

      <p className="footnote">
        Motore ibrido attivo: regole comportamentali e doppio modello Isolation Forest (host-outbound + network) su finestre da 60 secondi.
      </p>
    </main>
  )
}