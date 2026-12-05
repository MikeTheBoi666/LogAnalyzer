import { useEffect, useRef, useState } from 'react'
import FileUpload from './components/FileUpload'
import AlertsList from './components/AlertsList'
import LogsTable from './components/LogsTable'

export default function App() {
  const [status, setStatus] = useState('verifica in corso')
  const [activeTab, setActiveTab] = useState('analisi')

  // Configurazione subnet locali monitorate (modificabile dall'utente)
  const [localSubnets, setLocalSubnets] = useState('192.168.1.0/24')

  // Dati della sessione corrente
  const [fileName, setFileName] = useState('')
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [analysisError, setAnalysisError] = useState('')
  const [analysisSummary, setAnalysisSummary] = useState(null)
  const [logs, setLogs] = useState([])
  const [alerts, setAlerts] = useState([])
  const [selectedIds, setSelectedIds] = useState([])
  const [saveMessage, setSaveMessage] = useState('')

  // Dati salvati su PostgreSQL
  const [savedLogs, setSavedLogs] = useState([])
  const [savedAlerts, setSavedAlerts] = useState([])

  // Controllo richieste concorrenti per evitare sovrascritture da risposte tardive
  const activeRequestIdRef = useRef(0)
  const abortControllerRef = useRef(null)

  useEffect(() => {
    fetch('/api/health')
      .then((response) => {
        if (!response.ok) throw new Error('API/database non pronti')
        return response.json()
      })
      .then((data) => {
        setStatus(`API attiva · database ${data.database}`)
        return fetch('/api/logs')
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
      const response = await fetch('/api/analyze', {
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
    const logScelti = logs.filter((riga) => selectedIds.includes(riga.id))
    if (logScelti.length === 0) return

    setSaveMessage('Salvataggio in corso...')

    try {
      const response = await fetch('/api/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          logs: logScelti,
          alerts: alerts,
        }),
      })

      const data = await response.json()
      if (!response.ok) {
        throw new Error(data.detail || 'Errore durante il salvataggio nel database')
      }

      setSavedLogs(data.logs || [])
      setSavedAlerts(data.alerts || [])

      if (data.inserted_logs === 0) {
        setSaveMessage('I record selezionati sono già presenti nel database.')
      } else {
        setSaveMessage(`Salvati ${data.inserted_logs} nuovi record (e gli avvisi ibridi rilevati) su PostgreSQL.`)
      }
    } catch (err) {
      setSaveMessage(`Errore: ${err.message}`)
    }
  }

  const hostMlStats = analysisSummary?.ml_statistics?.['host-outbound']
  const netMlStats = analysisSummary?.ml_statistics?.network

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
          className={activeTab === 'storico' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('storico')}
        >
          Storico salvati ({savedLogs.length})
        </button>

        <button type="button" className="tab" disabled>
          Monitoraggio Real-Time (prossimo incremento)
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

          {logs.length > 0 && (
            <div className="save-bar">
              <button
                type="button"
                className="upload-btn"
                disabled={selectedIds.length === 0 || isAnalyzing}
                onClick={salvaSelezionati}
              >
                Salva log selezionati ({selectedIds.length})
              </button>
              {saveMessage && <span className="save-msg">{saveMessage}</span>}
            </div>
          )}
        </>
      )}

      {activeTab === 'storico' && (
        <>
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