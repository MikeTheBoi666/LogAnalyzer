import { useEffect, useRef, useState } from 'react'
import AlertsList from './AlertsList'
import LogsTable from './LogsTable'
import { requestJSON } from '../realtimeApi.js'

const empty = { running: false, mode: 'idle', statistics: {}, alerts: [], recent_events: [], closed_windows: [] }
const number = (n) => (n ?? 0).toLocaleString('it-IT')
const date = (epoch) => epoch == null ? '—' : new Date(epoch * 1000).toLocaleString('it-IT')

export default function RealtimeMonitor({ localSubnets, onSubnetsChange, onHistoryUpdated }) {
  const [snapshot, setSnapshot] = useState(empty)
  const [mode, setMode] = useState('windows_live')
  const [iface, setIface] = useState('eth0')
  const [captureInterface, setCaptureInterface] = useState('')
  const [captureScope, setCaptureScope] = useState('host')
  const [networkAuthorized, setNetworkAuthorized] = useState(false)
  const interfaces = (snapshot.capture_interfaces || []).filter((item) => captureScope === 'network' || item.host_ip)
  const chosenInterface = interfaces.find((item) => item.key === captureInterface)
  const [br004, setBr004] = useState(true)
  const [ready, setReady] = useState(false)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [pollError, setPollError] = useState('')
  const [eventQuery, setEventQuery] = useState('events_page=1')
  // Una soglia e le sole eccezioni rappresentano anche selezioni di molte pagine.
  // Le connessioni successive alla soglia sono selezionate per impostazione iniziale.
  const [excludedThrough, setExcludedThrough] = useState(0)
  const [toggled, setToggled] = useState(() => new Set())
  const [saveAlerts, setSaveAlerts] = useState(false)
  const [message, setMessage] = useState('')
  const [page, setPage] = useState(0)
  const version = useRef(0)
  const actionLock = useRef(false)
  const session = useRef('')
  const mounted = useRef(false)

  function accept(data) {
    if (session.current !== data.session_id) {
      session.current = data.session_id
      setEventQuery('events_page=1')
      setExcludedThrough(0)
      setToggled(new Set())
      setSaveAlerts(false); setMessage(''); setPage(0)
    }
    // Start/stop restituiscono lo stato standard. Mantieni la pagina fino al prossimo poll.
    setSnapshot((previous) => previous.session_id === data.session_id && !data.event_page
      ? { ...data, event_page: previous.event_page } : data)
    setReady(true)
  }

  // One non-overlapping request at a time; ignore responses from before start/stop.
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false; version.current += 1 }
  }, [])
  useEffect(() => {
    if (busy) return undefined
    let cancelled = false
    let timer
    const controller = new AbortController()
    const poll = async () => {
      const current = version.current
      try {
        const data = await requestJSON('/api/realtime/status?' + eventQuery, { signal: controller.signal })
        if (!cancelled && current === version.current && !actionLock.current) {
          accept(data); setPollError('')
        }
      } catch (err) {
        if (!cancelled && current === version.current) setPollError(err.message)
      } finally {
        if (!cancelled) timer = setTimeout(poll, 1000)
      }
    }
    poll()
    return () => { cancelled = true; clearTimeout(timer); controller.abort() }
  }, [busy, eventQuery])

  async function action(name, fn) {
    if (actionLock.current) return
    actionLock.current = true; version.current += 1
    setBusy(name); setError(''); setMessage('')
    try { await fn() } catch (err) { if (mounted.current) setError(err.message) }
    finally { actionLock.current = false; if (mounted.current) setBusy('') }
  }

  const start = () => action('start', async () => {
    const form = new FormData()
    form.set('mode', mode); form.set('local_subnets', localSubnets.trim())
    form.set('interface', iface.trim()); form.set('enable_br004', String(br004))
    if (mode === 'windows_live') {
      if (!chosenInterface) throw new Error('Seleziona un’interfaccia disponibile.')
      form.set('interface', chosenInterface.key)
      form.set('capture_scope', captureScope)
      form.set('network_authorized', String(networkAuthorized))
    }
    const data = await requestJSON('/api/realtime/start', { method: 'POST', body: form, headers: mode === 'windows_live' ? { 'X-Local-Capture': '1' } : {} }, 30000)
    if (mounted.current) { accept(data); setPollError('') }
  })
  const stop = () => action('stop', async () => {
    const data = await requestJSON('/api/realtime/stop?flush=true', { method: 'POST' }, 30000)
    if (mounted.current) { accept(data); setPollError('') }
  })

  const events = snapshot.event_page
  const rows = events?.rows ?? []
  const through = events?.until ?? 0
  const newCount = (events?.total ?? 0) - through
  const alerts = snapshot.alerts || []
  const stats = snapshot.statistics || {}
  const selectedIds = rows.filter((row) =>
    (row.sequence > excludedThrough) !== toggled.has(row.sequence)
  ).map((row) => row.id)
  let selectedCount = through - excludedThrough
  for (const n of toggled) selectedCount += n <= excludedThrough ? 1 : -1

  function changeEventPage(number) {
    // Solo la prima pagina segue gli arrivi. Le altre mantengono lo stesso riferimento.
    const params = new URLSearchParams({ events_page: number })
    if (number > 1) {
      params.set('events_until', through)
      params.set('events_session', snapshot.session_id)
    }
    setEventQuery(params.toString())
  }

  function toggleSelezione(id) {
    if (busy) return
    const n = rows.find((row) => row.id === id).sequence
    setToggled((previous) => {
      const next = new Set(previous)
      if (next.has(n)) next.delete(n)
      else next.add(n)
      return next
    })
  }

  function toggleSelezionaTutti() {
    if (busy) return
    setExcludedThrough(selectedCount === through ? through : 0)
    setToggled(new Set())
  }
  const countPages = Math.max(1, Math.ceil(alerts.length / 20))
  const shownPage = Math.min(page, countPages - 1)
  const locked = !ready || !!busy || !!pollError || snapshot.running
  const save = () => action('save', async () => {
    const data = await requestJSON('/api/logs', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        logs: [], alerts: saveAlerts ? alerts : [],
        realtime: {
          session_id: snapshot.session_id, through,
          excluded_through: excludedThrough, toggled: [...toggled],
        },
      }),
    }, 180000)
    // Parent remains responsible for its historical data.
    onHistoryUpdated?.(data.logs || [], data.alerts || [])
    if (mounted.current) {
      setMessage(`Salvataggio completato: ${data.inserted_logs ?? 0} nuovi log.`)
      // Non riseleziona automaticamente i record appena salvati.
      setExcludedThrough(through)
      setToggled(new Set())
    }
  })

  return (
    <section aria-label="Monitoraggio real-time">
      <h2>Monitoraggio Real-Time</h2>
      <div className="subnet-box">
        <label htmlFor="rt-subnets">Subnet locali</label>
        <input id="rt-subnets" className="subnet-input" value={localSubnets} disabled={locked}
          onChange={(e) => { onSubnetsChange(e.target.value); setNetworkAuthorized(false) }} placeholder={mode === 'zeek_live' ? 'es. 172.19.0.0/16' : '192.168.1.0/24'} />
        <label htmlFor="rt-mode">Sorgente dati</label>
        <select id="rt-mode" className="subnet-input" value={mode} disabled={locked} onChange={(e) => setMode(e.target.value)}>
          <option value="windows_live">PC Windows (cattura automatica)</option>
          <option value="http_push">Collector locale / replay HTTP</option>
          <option value="spool_tail">File Zeek condiviso (spool)</option>
          <option value="zeek_live">Zeek live nel container</option>
        </select>
        {mode === 'zeek_live' && <>
          <label htmlFor="rt-interface">Interfaccia nel container</label>
          <input id="rt-interface" className="subnet-input" value={iface} disabled={locked} onChange={(e) => setIface(e.target.value)} />
          <small className="subnet-hint">Zeek acquisisce direttamente sull'interfaccia del container. Usa <code>docker compose exec backend hostname -I</code> per individuare il suo IP e verifica il CIDR effettivo della rete Docker. La cattura Docker non rappresenta automaticamente il traffico del PC Windows.</small>
        </>}
        {mode === 'spool_tail' && <small className="subnet-hint">Scrivi nuove righe JSONL in realtime_spool/conn.log dopo l'avvio. Non ruotare il file durante la sessione.</small>}
        {mode === 'windows_live' && <>
          <label htmlFor="rt-capture-scope">Ambito di monitoraggio</label>
          <select id="rt-capture-scope" className="subnet-input" value={captureScope} disabled={locked} onChange={(e) => { setCaptureScope(e.target.value); setCaptureInterface(''); setNetworkAuthorized(false) }}>
            <option value="host">Singolo PC</option>
            <option value="network">Rete locale (traffico visibile)</option>
          </select>
          {captureScope === 'network' && <>
            <small className="subnet-hint">Acquisisce il traffico IPv4 visibile relativo alle subnet indicate, anche da altri host. Per copertura dell’intera LAN serve un punto di osservazione adeguato (router, TAP o porta mirror). La modalità promiscua non aggira l’isolamento Wi-Fi o dello switch.</small>
            <label className="checkbox-inline"><input type="checkbox" checked={networkAuthorized} disabled={locked} onChange={(e) => setNetworkAuthorized(e.target.checked)} /> Confermo di essere autorizzato a monitorare le subnet indicate.</label>
          </>}
          <label htmlFor="rt-capture-interface">Interfaccia di cattura Windows</label>
          <select id="rt-capture-interface" className="subnet-input" value={captureInterface} disabled={locked || !snapshot.agent_available} onChange={(e) => { setCaptureInterface(e.target.value); setNetworkAuthorized(false) }}>
            <option value="">Seleziona interfaccia</option>
            {interfaces.map((item) => <option key={item.key} value={item.key}>{item.number}. {item.name} — {item.host_ip || 'senza IPv4 (es. mirror)'}</option>)}
          </select>
          {!snapshot.agent_available && <small className="subnet-hint">Agente Windows non connesso. Controlla l’avvio automatico.</small>}
          {snapshot.agent_available && interfaces.length === 0 && !snapshot.running && <small className="subnet-hint">Nessuna interfaccia Npcap disponibile per questo ambito.</small>}
          <small className="subnet-hint">{captureScope === 'host' ? 'Scegli la scheda del PC e verifica che la subnet includa il suo IPv4.' : 'Scegli la scheda collegata alla rete da osservare o alla porta mirror. Può non avere un IPv4.'} Nessun filtro sulle porte TCP/UDP.</small>
        </>}
        {mode === 'http_push' && <small className="subnet-hint">Avvia prima la sessione, poi il collector o il replay da terminale. Nessuna cattura parte automaticamente sul PC.</small>}
        <label className="checkbox-inline"><input type="checkbox" checked={br004} disabled={locked} onChange={(e) => setBr004(e.target.checked)} /> BR-004 sperimentale</label>
        <div className="save-bar">
          <button type="button" className="upload-btn" disabled={locked || !localSubnets.trim() || (mode === 'windows_live' && (!snapshot.agent_available || !chosenInterface || (captureScope === 'network' && !networkAuthorized))) || (mode === 'zeek_live' && !iface.trim())} onClick={start}>{busy === 'start' ? 'Avvio…' : 'Avvia monitoraggio'}</button>
          <button type="button" className="stop-btn" disabled={!!busy || !ready || (!snapshot.running && !snapshot.error && !pollError)} onClick={stop}>{busy === 'stop' ? 'Arresto…' : 'Arresta monitoraggio'}</button>
        </div>
      </div>
      {error && <p className="error-msg" role="alert">{error}</p>}
      {pollError && <p className="error-msg" role="alert">Stato non aggiornato: {pollError}. Nuovo tentativo automatico.</p>}
      {snapshot.error && <p className="error-msg" role="alert">Sessione interrotta: {snapshot.error}</p>}
      <div className="info-box" aria-live="polite">
        <strong>Stato: </strong>{!ready ? 'Connessione…' : pollError ? 'Non verificabile' : snapshot.running ? 'Sessione attiva' : snapshot.error ? 'Errore' : 'Inattivo'}
        <br /><strong>Sorgente effettiva:</strong> {snapshot.source_label || '—'}
        {snapshot.mode === 'windows_live' && snapshot.capture_interface && <><br /><strong>Interfaccia effettiva:</strong> {snapshot.capture_interface.number}. {snapshot.capture_interface.name} ({snapshot.capture_interface.host_ip || 'senza IPv4'})<br /><strong>Ambito effettivo:</strong> {snapshot.capture_scope === 'network' ? 'Rete locale visibile' : 'Singolo PC'}</>}
        {snapshot.capture_scope === 'network' && <><br /><small>La copertura dipende dal punto di cattura. L’assenza di log di un dispositivo non dimostra che sia inattivo. I modelli v3 non sono stati ricalibrati per una LAN completa.</small></>}
        <br /><strong>Subnet effettive:</strong> {(snapshot.local_subnets || []).join(', ') || '—'}
        <br /><strong>Avvio:</strong> {date(snapshot.started_at)} · <strong>Arresto:</strong> {date(snapshot.stopped_at)}
        {snapshot.mode === 'windows_live' && <p><strong>Collector Windows:</strong> {snapshot.running ? ({waiting:'In attesa dell’agente locale',starting:'Avvio cattura',capturing:'Processi di cattura avviati',error:'Errore'}[snapshot.collector?.state] || 'In attesa') : 'Arrestato'} · {number(snapshot.collector?.captured_bytes)} byte acquisiti · {number(snapshot.collector?.zeek_records)} connessioni emesse da Zeek{snapshot.collector?.message ? ` · ${snapshot.collector.message}` : ''}</p>}
        {snapshot.running && snapshot.mode === 'http_push' && <p>Sessione collector: <code>{snapshot.session_id}</code></p>}
      </div>
      <div className="rt-metrics">
        {[
          ['Eventi validi ricevuti', stats.valid_events], ['Eventi accettati', stats.accepted],
          ['Eventi elaborati', stats.processed_events], ['Finestre chiuse', stats.closed_windows],
          ['Alert ibridi totali', stats.hybrid_events], ['Eventi in buffer', stats.buffered_events],
          ['Eventi tardivi scartati', stats.late], ['Timestamp futuri scartati', stats.future],
          ['Righe non valide', stats.invalid_rows],
        ].map(([label, value]) => <div key={label} className="rt-metric"><small>{label}</small><strong>{number(value)}</strong></div>)}
      </div>
      {(stats.late > 0 || stats.future > 0) && <p className="subnet-hint">Gli eventi fuori dalle finestre ammesse non partecipano alla detection. Zeek può emettere un record dopo la fine della connessione.</p>}
      {stats.pending_unprocessed_on_stop > 0 && <p className="error-msg">Eventi accettati rimasti non elaborati: {number(stats.pending_unprocessed_on_stop)}</p>}
      <h2>Finestre recenti ({(snapshot.closed_windows || []).length})</h2>
      <div className="rt-scroll"><table className="logs-table"><thead><tr><th>Fine finestra</th><th>Eventi</th><th>Network ML</th><th>Host ML</th><th>Regole</th><th>Ibridi</th><th>Tipo</th></tr></thead><tbody>
        {(snapshot.closed_windows || []).slice(0, 20).map((w) => <tr key={w.window_end_epoch}><td>{date(w.window_end_epoch)}</td><td>{w.event_count}</td><td>{w.ml_statistics?.network?.alerts ?? 0}</td><td>{w.ml_statistics?.['host-outbound']?.alerts ?? 0}</td><td>{w.behavioral_alerts}</td><td>{w.hybrid_alerts}</td><td>{w.partial_window ? 'Chiusura anticipata' : 'Completa'}</td></tr>)}
      </tbody></table></div>
      <h2>Alert disponibili ({alerts.length} / {number(stats.hybrid_events)} totali)</h2>
      {alerts.some((a) => a.partial_window) && <p className="subnet-hint">Sono presenti alert generati anche su finestre chiuse anticipatamente allo stop.</p>}
      <AlertsList alerts={alerts.slice(shownPage * 20, (shownPage + 1) * 20)} />
      {alerts.length === 0 && <p>Nessun alert disponibile.</p>}
      {alerts.length > 20 && <div className="pagination-bar"><button type="button" disabled={shownPage === 0} onClick={() => setPage(shownPage - 1)}>Precedente</button><span>{shownPage + 1} / {countPages}</span><button type="button" disabled={shownPage + 1 >= countPages} onClick={() => setPage(shownPage + 1)}>Successiva</button></div>}
      <p className="subnet-hint">
        Connessioni valide della sessione: <strong>{events?.total ?? 0}</strong>, comprese quelle tardive.
        Dopo lo stop puoi ancora consultarle. Salva i record da conservare prima di una nuova cattura
        o del riavvio del backend. I nuovi record vengono selezionati automaticamente. La selezione vale per tutte le pagine visualizzabili.
      </p>
      {newCount > 0 && <div className="save-bar">
        <span>Nuove connessioni fuori dalla selezione: {newCount}</span>
        <button type="button" className="tab" onClick={() => changeEventPage(1)}>Mostra le nuove connessioni</button>
      </div>}
      <div className="rt-scroll">
        <LogsTable
          logs={rows}
          pageResetKey={snapshot.session_id ?? ''}
          pagination={{ ...events, onChange: changeEventPage }}
          selectedIds={selectedIds}
          selectedCount={selectedCount}
          title="Connessioni della sessione"
          onToggleSelect={toggleSelezione}
          onToggleSelectAll={toggleSelezionaTutti}
        />
      </div>
      <div className="save-bar"><label className="checkbox-inline"><input type="checkbox" checked={saveAlerts} onChange={(e) => setSaveAlerts(e.target.checked)} /> Includi tutti gli alert disponibili</label>
        <button type="button" className="upload-btn" disabled={!!busy || !!pollError || (!selectedCount && !(saveAlerts && alerts.length))} onClick={save}>Salva selezionati ({selectedCount} log{saveAlerts ? ` + ${alerts.length} alert` : ''})</button>
      </div>
      {message && <p className="save-msg">{message}</p>}
      <p className="subnet-hint">Il cambio scheda non interrompe la sessione. Usa Arresta monitoraggio per fermare l'acquisizione lato server. Nessun dato viene salvato automaticamente nello storico.</p>
      <style>{`.rt-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.65rem}.rt-metric{display:flex;flex-direction:column;border:1px solid #e2e8f0;border-radius:9px;padding:.7rem;background:#f8fafc}.rt-metric small{color:#475569}.rt-metric strong{font-size:1.35rem}.rt-scroll{overflow-x:auto}`}</style>
    </section>
  )
}
