const PRIORITY_LABELS = {
  high: 'Priorità ALTA',
  medium: 'Priorità MEDIA',
  low: 'Priorità BASSA',
}

function formatLocalRange(startIso, endIso) {
  if (!startIso || !endIso) return null
  const start = new Date(startIso)
  const end = new Date(endIso)
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return null

  const opts = { hour: '2-digit', minute: '2-digit', second: '2-digit' }
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Locale'
  return `${start.toLocaleTimeString([], opts)} → ${end.toLocaleTimeString([], opts)} (${tz})`
}

export default function AlertsList({ alerts }) {
  if (alerts.length === 0) return null

  return (
    <section>
      <h2>Eventi e avvisi rilevati ({alerts.length})</h2>

      {alerts.map((avviso) => {
        const priority = (avviso.priority || 'low').toLowerCase()
        const priorityText = PRIORITY_LABELS[priority] || `Priorità ${priority}`
        const isNetwork = avviso.analysis_scope === 'network'
        const scopeLabel = isNetwork
          ? 'Ambito: Network (Intera rete osservata)'
          : `Ambito: Host (${avviso.host_ip || avviso.ip}${avviso.traffic_direction ? ` · ${avviso.traffic_direction}` : ''})`

        const localRange = formatLocalRange(avviso.window_start, avviso.window_end)
        const evidenceList = Array.isArray(avviso.evidence) ? avviso.evidence : []

        return (
          <div key={avviso.id} className={`alert-box priority-${priority}`}>
            <div className="alert-header">
              <span className={`badge badge-${priority}`}>{priorityText}</span>
              <span className="badge badge-scope">{scopeLabel}</span>
              {avviso.detected_by_both ? (
                <span className="badge badge-hybrid">Correlato: Regole + ML</span>
              ) : (
                avviso.detection_method && (
                  <span className="badge badge-single">{avviso.detection_method}</span>
                )
              )}
            </div>

            <div className="alert-title">
              <strong>{avviso.tipo}</strong>
              {typeof avviso.anomaly_score === 'number' && (
                <> · Max anomaly score: <strong>{avviso.anomaly_score}</strong></>
              )}
            </div>

            <div className="alert-meta">
              <span>
                <strong>Finestra UTC:</strong> {avviso.finestra}
              </span>
              {localRange && (
                <span> · <strong>Ora locale:</strong> {localRange}</span>
              )}
              {!isNetwork && (
                <span> · <strong>Dispositivo:</strong> <code>{avviso.ip}</code></span>
              )}
            </div>

            <p className="alert-reason">{avviso.motivo}</p>

            {evidenceList.length > 0 && (
              <details className="evidence-details">
                <summary>
                  Dettaglio evidenze correlate ({evidenceList.length})
                </summary>
                <div className="evidence-list">
                  {evidenceList.map((ev, idx) => (
                    <div key={idx} className="evidence-item">
                      <strong>
                        #{idx + 1}{' '}
                        {ev.detection_method === 'isolation_forest'
                          ? 'Isolation Forest (ML)'
                          : `Regola comportamentale${ev.rule_id ? ` (${ev.rule_id})` : ''}`}
                      </strong>
                      {ev.type && <> · Tipo: <code>{ev.type}</code></>}
                      {typeof ev.anomaly_score === 'number' && (
                        <> · Score: <strong>{Number(ev.anomaly_score).toFixed(4)}</strong></>
                      )}
                      {ev.model_version && <> · Modello: <code>{ev.model_version}</code></>}
                      {ev.source_ip && <> · Sorgente: <code>{ev.source_ip}</code></>}
                      {ev.target_ip && <> · Destinazione: <code>{ev.target_ip}</code></>}
                      {ev.observed_value !== undefined && ev.threshold !== undefined && (
                        <> · Osservato: <strong>{ev.observed_value}</strong> (soglia: {ev.threshold})</>
                      )}
                      {ev.reason && <p>{ev.reason}</p>}
                      {ev.features_used && typeof ev.features_used === 'object' && (
                        <small className="features-line">
                          Features:{' '}
                          {Object.entries(ev.features_used)
                            .map(([k, v]) => `${k}=${v}`)
                            .join(', ')}
                        </small>
                      )}
                    </div>
                  ))}
                </div>
              </details>
            )}
          </div>
        )
      })}
    </section>
  )
}