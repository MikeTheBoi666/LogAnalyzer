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

    // Legge il contenuto del file per verificare che non sia testo casuale
    const contenuto = await file.text()

    if (nome.endsWith('.json')) {
      try {
        JSON.parse(contenuto)
      } catch {
        setError('Il file .json non contiene un JSON valido.')
        return
      }
    }

    if (nome.endsWith('.log')) {
      const primaRiga = contenuto.trim().split('\n')[0] || ''
      // I log Zeek hanno intestazioni #fields, colonne separate da TAB (\t) oppure righe JSON ({...})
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