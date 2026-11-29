import { useState } from 'react'

export default function FileUpload({ onFileSelected }) {
  const [isDragging, setIsDragging] = useState(false)
  const [error, setError] = useState('')

  async function validaECarica(file) {
    if (!file) return

    const nome = file.name.toLowerCase()
    const formatoValido = nome.endsWith('.log') || nome.endsWith('.json')

    if (!formatoValido) {
      setError('Formato non valido. Carica solo file .log o .json')
      return
    }

    if (file.size === 0) {
      setError('Il file selezionato è vuoto.')
      return
    }

    const contenuto = await file.text()
    const righeNonVuote = contenuto
      .split('\n')
      .map((r) => r.trim())
      .filter(Boolean)

    if (righeNonVuote.length === 0) {
      setError('Il file selezionato non contiene righe valide.')
      return
    }

    if (nome.endsWith('.json')) {
      try {
        JSON.parse(contenuto)
      } catch {
        // Supporta anche il formato JSON Lines (una riga JSON per ogni connessione Zeek)
        const tutteRigheJson = righeNonVuote.every((riga) => {
          try {
            const parsed = JSON.parse(riga)
            return typeof parsed === 'object' && parsed !== null
          } catch {
            return false
          }
        })
        if (!tutteRigheJson) {
          setError('Il file .json non contiene un JSON o JSON Lines valido.')
          return
        }
      }
    }

    if (nome.endsWith('.log')) {
      const primaRiga = righeNonVuote[0] || ''
      const sembraLogValido =
        contenuto.includes('#fields') ||
        contenuto.includes('\t') ||
        primaRiga.startsWith('{')

      if (!sembraLogValido) {
        setError('Il file .log non ha una struttura valida (atteso formato Zeek o JSON).')
        return
      }
    }

    setError('')
    onFileSelected(file)
  }

  function handleDrop(e) {
    e.preventDefault()
    setIsDragging(false)
    validaECarica(e.dataTransfer.files[0])
  }

  return (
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
            accept=".log,.json"
            hidden
            onChange={(e) => validaECarica(e.target.files[0])}
          />
        </label>
      </div>

      {error && <p className="error-msg">{error}</p>}
    </section>
  )
}