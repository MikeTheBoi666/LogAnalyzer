export default function AlertsList({ alerts }) {
  if (alerts.length === 0) return null

  return (
    <section>
      <h2>Avvisi rilevati ({alerts.length})</h2>

      {alerts.map((avviso) => (
        <div key={avviso.id} className="alert-box">
          <strong>{avviso.tipo}</strong>
          {avviso.detection_method && <> · Motore: <em>{avviso.detection_method}</em></>}
          {' '}· Finestra: {avviso.finestra}
          {' '}· IP: <code>{avviso.ip}</code>
          {typeof avviso.anomaly_score === 'number' && (
            <> · Anomaly score: <strong>{avviso.anomaly_score}</strong></>
          )}
          <p>{avviso.motivo}</p>
        </div>
      ))}
    </section>
  )
}