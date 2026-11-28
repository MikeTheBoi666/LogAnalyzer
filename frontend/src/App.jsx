import { useEffect, useState } from 'react'
import { MOCK_LOGS, MOCK_ALERTS, MOCK_HISTORY_LOGS } from './mockData'
import FileUpload from './components/FileUpload'
import AlertsList from './components/AlertsList'
import LogsTable from './components/LogsTable'

export default function App() {
  // =========================================================================
  // 1. STATI DEL COMPONENTE (la "memoria" della pagina)
  // =========================================================================
  const [status, setStatus] = useState('verifica in corso')
  const [activeTab, setActiveTab] = useState('analisi') // 'analisi' oppure 'storico'

  // Dati della sessione corrente (file appena caricato)
  const [fileName, setFileName] = useState('')
  const [logs, setLogs] = useState([])
  const [alerts, setAlerts] = useState([])
  const [selectedIds, setSelectedIds] = useState([]) // ID delle righe spuntate
  const [saveMessage, setSaveMessage] = useState('')

  // Dati salvati nello storico (simulazione del database PostgreSQL)
  const [savedLogs, setSavedLogs] = useState(MOCK_HISTORY_LOGS)
  const [savedAlerts, setSavedAlerts] = useState([])

  // =========================================================================
  // 2. CONTROLLO INIZIALE (eseguito una sola volta all'apertura della pagina)
  // =========================================================================
  useEffect(() => {
    fetch('/api/health')
      .then((response) => {
        if (!response.ok) throw new Error('API/database non pronti')
        return response.json()
      })
      .then((data) => setStatus(`API attiva · database ${data.database}`))
      .catch(() => setStatus('API o database non disponibili: modalità mock attiva'))
  }, [])

  // =========================================================================
  // 3. FUNZIONI DI GESTIONE (cosa succede quando l'utente interagisce)
  // =========================================================================

  // Scatta quando FileUpload valida con successo un file .log o .json
  function handleFileSelected(file) {
    setFileName(file.name)
    // TODO integrazione backend: sostituire i MOCK con la chiamata POST /api/logs/upload
    setLogs(MOCK_LOGS)
    setAlerts(MOCK_ALERTS)
    setSelectedIds(MOCK_LOGS.map((riga) => riga.id)) // Seleziona tutte le righe di default
    setSaveMessage('')
  }

  // Aggiunge o rimuove l'ID di una riga quando l'utente clicca sulla checkbox
  function toggleSelezione(id) {
    if (selectedIds.includes(id)) {
      setSelectedIds(selectedIds.filter((item) => item !== id))
    } else {
      setSelectedIds([...selectedIds, id])
    }
  }

  // Copia nello storico solo i record spuntati che non sono già stati salvati
  function salvaSelezionati() {
    const logScelti = logs.filter((riga) => selectedIds.includes(riga.id))
    if (logScelti.length === 0) return

    // TODO integrazione backend: sostituire con chiamata POST per salvare su PostgreSQL
    const nuoviLog = logScelti.filter(
      (scelto) => !savedLogs.some((salvato) => salvato.id === scelto.id)
    )

    if (nuoviLog.length === 0) {
      setSaveMessage('I record selezionati sono già presenti nello storico.')
      return
    }

    setSavedLogs([...savedLogs, ...nuoviLog])

    const nuoviAvvisi = alerts.filter(
      (avviso) => !savedAlerts.some((salvato) => salvato.id === avviso.id)
    )
    setSavedAlerts([...savedAlerts, ...nuoviAvvisi])

    setSaveMessage(`Salvati ${nuoviLog.length} nuovi record nello storico.`)
  }

  // =========================================================================
  // 4. INTERFACCIA GRAFICA (JSX)
  // =========================================================================
  return (
    <main>
      {/* Intestazione */}
      <small>Group 39 · Ambiente di sviluppo</small>
      <h1>Log Analyzer</h1>
      <p>Webapp per l'analisi dei log di rete di un singolo dispositivo</p>

      {/* Stato connessione API / Database */}
      <section>
        <h2>Stato dei servizi</h2>
        <p>{status}</p>
      </section>

      {/* Barra di navigazione tra le modalità */}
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

      {/* VISTA 1: Caricamento file, avvisi e tabella con selezione */}
      {activeTab === 'analisi' && (
        <>
          <FileUpload onFileSelected={handleFileSelected} />

          {fileName && (
            <>
              <p>
                File selezionato: <strong>{fileName}</strong>
              </p>

              <div className="info-box">
                <strong>Sorgenti rilevate:</strong> Connessioni (disponibili) · DNS e HTTP (non presenti — l'assenza di sorgenti opzionali non è un errore)
              </div>
            </>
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

      {/* VISTA 2: Consultazione log e avvisi salvati */}
      {activeTab === 'storico' && (
        <>
          <AlertsList alerts={savedAlerts} />
          <LogsTable logs={savedLogs} title="Record salvati nel database (Mock)" />
        </>
      )}

      <p className="footnote">
        Struttura iniziale: rilevamento comportamentale e Isolation Forest saranno integrati successivamente.
      </p>
    </main>
  )
}