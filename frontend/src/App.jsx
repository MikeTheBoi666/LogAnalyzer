import { useEffect, useState } from 'react'

// Dati di esempio per testare la tabella prima di collegare il backend
const MOCK_LOGS = [
  {
    timestamp: '2026-11-21T10:30:15Z',
    src_ip: '192.168.1.10',
    dst_ip: '8.8.8.8',
    dst_port: 443,
    protocol: 'tcp',
    duration: 1.25,
    bytes_sent: 1024,
    bytes_received: 4096
  },
  {
    timestamp: '2026-11-21T10:31:02Z',
    src_ip: '192.168.1.10',
    dst_ip: '185.220.101.4',
    dst_port: 8080,
    protocol: 'tcp',
    duration: 0.45,
    bytes_sent: 512,
    bytes_received: 128
  }
]

export default function App() {
  const [status, setStatus] = useState('verifica in corso')
  const [fileName, setFileName] = useState('')
  const [isDragging, setIsDragging] = useState(false)
  const [logs, setLogs] = useState([])

  useEffect(() => {
    fetch('/api/health')
      .then((response) => {
        if (!response.ok) throw new Error('API/database non pronti')
        return response.json()
      })
      .then((data) => setStatus(`API attiva · database ${data.database}`))
      .catch(() => setStatus('API o database non disponibili: modalità mock attiva'))
  }, [])

  function caricaFile(file) {
    if (!file) return
    setFileName(file.name)
    // Per ora carichiamo i dati finti; poi qui metteremo la chiamata fetch al backend
    setLogs(MOCK_LOGS)
  }

  function handleDrop(e) {
    e.preventDefault()
    setIsDragging(false)
    const file = e.dataTransfer.files[0]
    caricaFile(file)
  }

  return (
    <main>
      <small>Group 39 · Ambiente di sviluppo</small>
      <h1>Log Analyzer</h1>
      <p>Webapp per l'analisi dei log di rete di un singolo dispositivo</p>

      <section>
        <h2>Stato dei servizi</h2>
        <p>{status}</p>
      </section>

      <section>
        <h2>Caricamento log</h2>

        <div
          className={`dropzone ${isDragging ? 'dragging' : ''}`}
          onDragOver={(e) => {
            e.preventDefault()
            setIsDragging(true)
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
        >
          <p>Trascina qui il file (es. conn.log) oppure</p>

          <label className="upload-btn">
            Scegli file
            <input
              type="file"
              accept=".log,.json,.txt"
              hidden
              onChange={(e) => caricaFile(e.target.files[0])}
            />
          </label>
        </div>

        {fileName && <p>File selezionato: <strong>{fileName}</strong></p>}
      </section>

      {logs.length > 0 && (
        <section>
          <h2>Record caricati ({logs.length})</h2>
          <table className="logs-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>IP Sorgente</th>
                <th>IP Destinazione</th>
                <th>Porta</th>
                <th>Protocollo</th>
                <th>Durata</th>
                <th>Bytes Inviati</th>
                <th>Bytes Ricevuti</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((riga, i) => (
                <tr key={i}>
                  <td>{riga.timestamp}</td>
                  <td>{riga.src_ip}</td>
                  <td>{riga.dst_ip}</td>
                  <td>{riga.dst_port}</td>
                  <td>{riga.protocol}</td>
                  <td>{riga.duration}s</td>
                  <td>{riga.bytes_sent}</td>
                  <td>{riga.bytes_received}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <p className="footnote">
        Struttura iniziale: rilevamento comportamentale e Isolation Forest saranno integrati successivamente.
      </p>
    </main>
  )
}