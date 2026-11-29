import { useEffect, useState } from 'react'
import FileUpload from './components/FileUpload'
import AlertsList from './components/AlertsList'
import LogsTable from './components/LogsTable'

export default function App() {
  const [status, setStatus] = useState('verifica in corso')
  const [activeTab, setActiveTab] = useState('analisi') // 'analisi' oppure 'storico'

  // Dati della sessione corrente (file appena caricato)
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

  // Controllo stato servizi e caricamento storico salvato all'avvio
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
  }, [])

  // Invia il file reale al backend FastAPI per parsing e rilevamento ibrido
  async function handleFileSelected(file) {
    setFileName(file.name)
    setIsAnalyzing(true)
    setAnalysisError('')
    setAnalysisSummary(null)
    setSaveMessage('')

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch('/api/analyze', {
        method: 'POST',
        body: formData,
      })

      const data = await response.json()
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
      setLogs([])
      setAlerts([])
      setSelectedIds([])
      setAnalysisError(err.message || 'Errore di comunicazione con il backend')
    } finally {
      setIsAnalyzing(false)
    }
  }

  function toggleSelezione(id) {
    if (selectedIds.includes(id)) {
      setSelectedIds(selectedIds.filter((item) => item !== id))
    } else {
      setSelectedIds([...selectedIds, id])
    }
  }

  // Salva su PostgreSQL esclusivamente i log spuntati dall'utente
  async function salvaSelezionati() {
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
        setSaveMessage(`Salvati ${data.inserted_logs} nuovi record su PostgreSQL.`)
      }
    } catch (err) {
      setSaveMessage(`Errore: ${err.message}`)
    }
  }

  return (
    <main>
      <small>Group 39 · Ambiente integrato</small>
      <h1>Log Analyzer</h1>
      <p>Webapp per l'analisi dei log di rete di un singolo dispositivo</p>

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
          <FileUpload onFileSelected={handleFileSelected} />

          {fileName && (
            <p>
              File selezionato: <strong>{fileName}</strong>
              {isAnalyzing && ' · Analisi in corso...'}
            </p>
          )}

          {analysisError && <p className="error-msg">{analysisError}</p>}

          {analysisSummary && (
            <div className="info-box">
              <strong>Sorgenti rilevate:</strong> Connessioni (disponibili) · DNS e HTTP (non presenti — l'assenza di sorgenti opzionali non è un errore)
              <br />
              <strong>Riepilogo elaborazione:</strong> {analysisSummary.valid_events} eventi validi ·{' '}
              {analysisSummary.discarded_rows} righe scartate ·{' '}
              {analysisSummary.time_windows} finestre da 60s · Isolation Forest: {analysisSummary.ml_status}
            </div>
          )}

          <AlertsList alerts={alerts} />

          <LogsTable
            logs={logs}
            selectedIds={selectedIds}
            onToggleSelect={toggleSelezione}
          />

          {logs.length > 0 && (
            <div className="save-bar">
              <button
                type="button"
                className="upload-btn"
                disabled={selectedIds.length === 0}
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
        Motore ibrido attivo: regole comportamentali e Isolation Forest su finestre temporali da 60 secondi.
      </p>
    </main>
  )
}