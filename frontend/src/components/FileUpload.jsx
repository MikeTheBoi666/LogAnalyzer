import { useState } from 'react'

function isValidPcapMagic(bytes) {
  if (bytes.length < 4) return false
  const magic =
    ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0
  return (
    magic === 0xa1b2c3d4 ||
    magic === 0xd4c3b2a1 ||
    magic === 0xa1b23c4d ||
    magic === 0x4d3cb2a1 ||
    magic === 0x0a0d0d0a
  )
}

export default function FileUpload({ localSubnets, onSubnetsChange, onFileSelected }) {
  const [isDragging, setIsDragging] = useState(false)
  const [error, setError] = useState('')

  async function validaECarica(file) {
    if (!file) return

    if (!localSubnets || !localSubnets.trim()) {
      setError('Inserisci almeno una subnet locale in formato CIDR (es. 192.168.1.0/24).')
      return
    }

    const nome = file.name.toLowerCase()
    const isZeekJson = nome.endsWith('.log') || nome.endsWith('.json')
    const isPcap = nome.endsWith('.pcap') || nome.endsWith('.pcapng')

    if (!isZeekJson && !isPcap) {
      setError('Formato non valido. Carica file Zeek (.log, .json) oppure catture Wireshark (.pcap, .pcapng).')
      return
    }

    if (file.size === 0) {
      setError('Il file selezionato è vuoto.')
      return
    }

    if (isPcap) {
      const headerBuffer = await file.slice(0, 4).arrayBuffer()
      const headerBytes = new Uint8Array(headerBuffer)
      if (!isValidPcapMagic(headerBytes)) {
        setError('Il file selezionato non è una cattura PCAP o PCAPNG Wireshark valida.')
        return
      }
      setError('')
      onFileSelected(file)
      return
    }

    const anteprima = await file.slice(0, 65536).text()
    const righeCampione = anteprima
      .split('\n')
      .map((r) => r.trim())
      .filter(Boolean)

    if (righeCampione.length === 0) {
      setError('Il file selezionato non contiene righe valide.')
      return
    }

    if (righeCampione[0].startsWith('#') || righeCampione[0].startsWith('[')) {
      setError('Formato non supportato: è richiesto Zeek JSON Lines (un oggetto JSON {...} per ogni riga).')
      return
    }

    const righeDaVerificare =
      file.size > 65536 && righeCampione.length > 1
        ? righeCampione.slice(0, -1)
        : righeCampione

    const tutteJsonLinesValide = righeDaVerificare.every((riga) => {
      try {
        const parsed = JSON.parse(riga)
        return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      } catch {
        return false
      }
    })

    if (!tutteJsonLinesValide) {
      setError('Il file non è in formato Zeek JSON Lines valido (atteso un oggetto JSON per riga).')
      return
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
      <h2>Caricamento log e configurazione rete</h2>

      <div className="subnet-box">
        <label htmlFor="subnet-input">
          <strong>Subnet locali monitorate (CIDR, separate da virgola):</strong>
        </label>
        <input
          id="subnet-input"
          type="text"
          className="subnet-input"
          value={localSubnets}
          onChange={(e) => onSubnetsChange(e.target.value)}
          placeholder="es. 192.168.1.0/24"
        />
        <small className="subnet-hint">
          Esempio: <code>192.168.1.0/24</code> per reti domestiche oppure <code>192.0.2.0/24</code> per dataset sintetici.
        </small>
      </div>

      <div
        className={`dropzone ${isDragging ? 'dragging' : ''}`}
        onDragOver={(e) => {
          e.preventDefault()
          setIsDragging(true)
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
      >
        <p>
          Trascina qui un file Zeek JSON Lines (<code>conn.log</code>) oppure una cattura Wireshark (<code>.pcap</code>, <code>.pcapng</code>)
        </p>

        <label className="upload-btn">
          Scegli file
          <input
            type="file"
            accept=".log,.json,.pcap,.pcapng"
            hidden
            onChange={(e) => {
              validaECarica(e.target.files[0])
              e.target.value = ''
            }}
          />
        </label>
      </div>

      {error && <p className="error-msg">{error}</p>}
    </section>
  )
}