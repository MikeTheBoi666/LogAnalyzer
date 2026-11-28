export default function LogsTable({
  logs,
  selectedIds,
  onToggleSelect,
  title = 'Record caricati'
}) {
  if (logs.length === 0) return null

  const mostraCheckbox = Array.isArray(selectedIds)

  return (
    <section>
      <h2>
        {title} ({logs.length})
      </h2>
      <table className="logs-table">
        <thead>
          <tr>
            {mostraCheckbox && <th>Salva</th>}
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
          {logs.map((riga) => (
            <tr key={riga.id}>
              {mostraCheckbox && (
                <td>
                  <input
                    type="checkbox"
                    checked={selectedIds.includes(riga.id)}
                    onChange={() => onToggleSelect(riga.id)}
                  />
                </td>
              )}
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
  )
}