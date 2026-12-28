import { useEffect, useState } from 'react'

const PAGE_SIZE = 50

export default function LogsTable({
  logs,
  pageResetKey = logs,
  pagination,
  selectedIds,
  selectedCount = selectedIds?.length,
  onToggleSelect,
  onToggleSelectAll,
  title = 'Record caricati',
}) {
  const [page, setPage] = useState(1)

  useEffect(() => {
    setPage(1)
  }, [pageResetKey])

  if (logs.length === 0) return null

  const mostraCheckbox = Array.isArray(selectedIds)
  const selectedSet = new Set(selectedIds || [])
  const count = pagination?.until ?? logs.length
  const size = pagination?.size ?? PAGE_SIZE
  const totalPages = Math.max(1, Math.ceil(count / size))
  const currentPage = pagination?.number ?? Math.min(page, totalPages)
  const changePage = pagination?.onChange ?? setPage
  const startIdx = (currentPage - 1) * size
  const visibleLogs = pagination ? logs : logs.slice(startIdx, startIdx + size)

  return (
    <section>
      <div className="table-header-row">
        <h2>
          {title} ({count})
        </h2>

        {mostraCheckbox && onToggleSelectAll && (
          <button
            type="button"
            className="tab"
            onClick={onToggleSelectAll}
          >
            {selectedCount === count
              ? 'Deseleziona tutti'
              : `Seleziona tutti (${count})`}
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
        <div className="pagination-bar" style={{ flexWrap: 'wrap' }}>
          {pagination && <button type="button" className="tab" disabled={currentPage === 1}
            onClick={() => changePage(1)}>Più recenti</button>}
          <button
            type="button"
            className="tab"
            disabled={currentPage === 1}
            onClick={() => changePage(currentPage - 1)}
          >
            ← Precedente
          </button>
          <span>
            Pagina <strong>{currentPage}</strong> di <strong>{totalPages}</strong> (righe {startIdx + 1}–{Math.min(startIdx + size, count)})
          </span>
          {pagination && totalPages > 2 && (
            <form key={currentPage} onSubmit={(event) => {
              event.preventDefault()
              changePage(event.currentTarget.elements.targetPage.valueAsNumber)
            }}>
              <input type="number" aria-label="Numero pagina" name="targetPage" required
                min={1} max={totalPages} defaultValue={currentPage}
                style={{ width: '5rem', padding: '.45rem' }} />
              <button type="submit" className="tab">Vai</button>
            </form>
          )}
          <button
            type="button"
            className="tab"
            disabled={currentPage === totalPages}
            onClick={() => changePage(currentPage + 1)}
          >
            Successiva →
          </button>
          {pagination && <button type="button" className="tab" disabled={currentPage === totalPages}
            onClick={() => changePage(totalPages)}>Più vecchie</button>}
        </div>
      )}
    </section>
  )
}