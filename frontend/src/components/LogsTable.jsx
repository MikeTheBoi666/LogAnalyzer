import { useEffect, useState } from 'react'

const PAGE_SIZE = 50

export default function LogsTable({
  logs,
  selectedIds,
  onToggleSelect,
  onToggleSelectAll,
  title = 'Record caricati',
}) {
  const [page, setPage] = useState(1)

  useEffect(() => {
    setPage(1)
  }, [logs])

  if (logs.length === 0) return null

  const mostraCheckbox = Array.isArray(selectedIds)
  const selectedSet = new Set(selectedIds || [])
  const totalPages = Math.max(1, Math.ceil(logs.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const startIdx = (currentPage - 1) * PAGE_SIZE
  const visibleLogs = logs.slice(startIdx, startIdx + PAGE_SIZE)

  return (
    <section>
      <div className="table-header-row">
        <h2>
          {title} ({logs.length})
        </h2>

        {mostraCheckbox && onToggleSelectAll && (
          <button
            type="button"
            className="tab"
            onClick={onToggleSelectAll}
          >
            {selectedIds.length === logs.length
              ? 'Deseleziona tutti'
              : `Seleziona tutti (${logs.length})`}
          </button>
        )}
      </div>

      <table className="logs-table">
        <thead>
          <tr>
            {mostraCheckbox && <th>Salva</th>}
            <th>Timestamp</th>
            <th>IP Sorgente</th>
            <th>IP Destinazione</th>
            <th>Porta</th>
            <th>Protocollo</th>
            <th>Stato</th>
            <th>Durata</th>
            <th>Bytes Inviati</th>
            <th>Bytes Ricevuti</th>
          </tr>
        </thead>
        <tbody>
          {visibleLogs.map((riga) => (
            <tr key={riga.id}>
              {mostraCheckbox && (
                <td>
                  <input
                    type="checkbox"
                    checked={selectedSet.has(riga.id)}
                    onChange={() => onToggleSelect(riga.id)}
                  />
                </td>
              )}
              <td>{riga.timestamp}</td>
              <td>{riga.src_ip}</td>
              <td>{riga.dst_ip}</td>
              <td>{riga.dst_port ?? '-'}</td>
              <td>{riga.protocol}</td>
              <td>{riga.connection_state || riga.conn_state || '-'}</td>
              <td>{riga.duration !== null && riga.duration !== undefined ? `${riga.duration}s` : '-'}</td>
              <td>{riga.bytes_sent ?? '-'}</td>
              <td>{riga.bytes_received ?? '-'}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {totalPages > 1 && (
        <div className="pagination-bar">
          <button
            type="button"
            className="tab"
            disabled={currentPage === 1}
            onClick={() => setPage(currentPage - 1)}
          >
            ← Precedente
          </button>
          <span>
            Pagina <strong>{currentPage}</strong> di <strong>{totalPages}</strong> (righe {startIdx + 1}–{Math.min(startIdx + PAGE_SIZE, logs.length)})
          </span>
          <button
            type="button"
            className="tab"
            disabled={currentPage === totalPages}
            onClick={() => setPage(currentPage + 1)}
          >
            Successiva →
          </button>
        </div>
      )}
    </section>
  )
}