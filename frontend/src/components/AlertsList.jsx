export default function AlertsList({ alerts }) {
  if (alerts.length === 0) return null

  return (
    <section>
      <h2>Avvisi rilevati ({alerts.length})</h2>

      {alerts.map((avviso) => (
        <div key={avviso.id} className="alert-box">
          <strong>{avviso.tipo}</strong> · Finestra {avviso.finestra} · IP: <code>{avviso.ip}</code>
          <p>{avviso.motivo}</p>
        </div>
      ))}
    </section>
  )
}