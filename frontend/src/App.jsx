import { useEffect, useState } from 'react'

export default function App() {
  const [status, setStatus] = useState('verifica in corso')

  useEffect(() => {
    fetch('/api/health')
      .then((response) => {
        if (!response.ok) throw new Error('API/database non pronti')
        return response.json()
      })
      .then((data) => setStatus(`API attiva · database ${data.database}`))
      .catch(() => setStatus('API o database non disponibili: aggiorna la pagina'))
  }, [])

  return (
    <main>
      <small>Group 39 · Ambiente di sviluppo</small>
      <h1>Log Analyzer</h1>
      <p>Webapp per l'analisi dei log di rete di un singolo dispositivo.</p>
      <section>
        <h2>Stato dei servizi</h2>
        <p>{status}</p>
      </section>
      <p className="footnote">
        Struttura iniziale: caricamento log, rilevamento comportamentale e
        Isolation Forest devono ancora essere implementati.
      </p>
    </main>
  )
}
