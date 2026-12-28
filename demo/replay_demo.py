"""Avviare da terminale, poi premere Avvia monitoraggio nella dashboard locale.

Sorgente: Collector locale / replay HTTP. Subnet: 192.0.2.0/24. BR-004 attiva.
Il replay attende il primo minuto completo dopo il clic e la verifica batch.
Non recupera record precedenti al clic e non salva nello storico.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import uuid

ROOT = Path(__file__).resolve().parent
MANIFEST = json.loads((ROOT / 'expected_alerts.json').read_text(encoding='utf-8'))
SUBNET = MANIFEST['subnet']
SCENARIOS = MANIFEST['scenarios']
BASE = 'http://127.0.0.1:8000'


def call(path, body=None, headers=None):
    with urlopen(Request(BASE + path, data=body, headers=headers or {}), timeout=65) as resp:
        return json.load(resp)


def signature(alert):
    return (alert['analysis_scope'], alert.get('host_ip'), alert['traffic_direction'],
            tuple(sorted(alert['detection_methods'])), tuple(sorted(alert['rule_ids'])))


def expected(name):
    return Counter((a, b, c, tuple(d), tuple(e))
                   for a, b, c, d, e in SCENARIOS[name]['expected_signatures'])


def verify(name, alerts):
    actual = Counter(signature(a) for a in alerts)
    if actual != expected(name):
        raise RuntimeError(f'{name}: alert differenti dagli attesi.\nAttesi: {expected(name)}\nOttenuti: {actual}')
    for a in alerts:
        if 'isolation_forest' in a['detection_methods']:
            profile = 'network' if a['analysis_scope'] == 'network' else 'host-outbound'
            if MANIFEST['model_versions'][profile] not in a.get('model_versions', []):
                raise RuntimeError(f'{name}: versione del modello diversa da development v3 attesa.')
    return actual


def show(alerts):
    for a in alerts:
        scope = a.get('host_ip') or 'rete'
        score = a.get('anomaly_score')
        print(f"  {scope}: {a['detection_method']} | {', '.join(a['rule_ids']) or 'nessuna BR'}"
              + (f' | score={score}' if score is not None else ''), flush=True)


def load(name):
    file = ROOT / 'fixtures' / SCENARIOS[name]['file']
    rows = sorted((json.loads(l) for l in file.read_text(encoding='utf-8').splitlines() if l.strip()), key=lambda r:r['ts'])
    if len(rows) != SCENARIOS[name]['records']:
        raise ValueError(f'{file.name}: numero di record non corrispondente al manifest.')
    return file, rows


def split_windows(name, file, rows):
    grouped = defaultdict(list)
    for r in rows:
        grouped[int(r['ts'])//60*60].append(r)
    specs = SCENARIOS[name]['windows']
    if len(grouped) != len(specs):
        raise ValueError(f'{name}: numero di finestre inatteso.')
    loaded = {}
    for i, ((origin, chunk), spec) in enumerate(zip(sorted(grouped.items()), specs)):
        if len(chunk) != spec['records']:
            raise ValueError(f'{name}: numero di record inatteso nella finestra {i+1}.')
        key = f"{i+1:02d}-{spec['label']}"
        SCENARIOS[key] = spec
        loaded[key] = (file, chunk, origin)
    return loaded


def batch_check(name, file, *, verbose=True):
    boundary = 'DEMO' + uuid.uuid4().hex
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="local_subnets"\r\n\r\n{SUBNET}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{file.name}"\r\n'
            'Content-Type: application/octet-stream\r\n\r\n').encode() + file.read_bytes() + f'\r\n--{boundary}--\r\n'.encode()
    result = call('/api/analyze', body, {'Content-Type': f'multipart/form-data; boundary={boundary}'})
    summary = result['summary']
    if summary['valid_events'] != SCENARIOS[name]['records'] or summary['discarded_rows'] != 0:
        raise RuntimeError(f'{name}: parsing batch non corretto: {summary}')
    verify(name, result['alerts'])
    print(f'PASS batch — {name}', flush=True)
    if verbose:
        show(result['alerts'])


class SessionStopped(Exception):
    """Stop dalla dashboard o cambio di sessione durante la demo."""


def wait_for_start():
    # L'endpoint del collector non trasferisce log o alert durante l'attesa.
    previous = None
    initialized = False
    offline = False
    while True:
        try:
            state = call('/api/realtime/collector')
        except HTTPError:
            raise
        except (URLError, OSError):
            if not offline:
                print(f'Backend non raggiungibile su {BASE}. Attendo Docker Compose...', flush=True)
            offline = True
            time.sleep(2)
            continue
        if not initialized or offline:
            if not initialized:
                previous = state['session_id']
                initialized = True
                if state['running']:
                    print('Sessione già attiva ignorata. Arrestala prima di iniziare la demo.', flush=True)
            print(f'In attesa di Avvia monitoraggio | Collector locale / replay HTTP | {SUBNET} | BR-004 attiva',
                  flush=True)
            offline = False

        sid = state['session_id']
        if state['running'] and sid and sid != previous:
            previous = sid
            if state['mode'] != 'http_push':
                print('Sorgente diversa. Arresta e avvia con Collector locale / replay HTTP.', flush=True)
            elif state['local_subnets'] != [SUBNET]:
                print(f'Subnet diversa. Arresta e avvia con la sola subnet {SUBNET}.', flush=True)
            else:
                status = call('/api/realtime/status')
                if status['session_id'] == sid and status['running']:
                    stats = status['statistics']
                    if not stats['valid_events'] and not stats['invalid_rows']:
                        print('Avvio rilevato. Verifico la demo prima di inviare i record.', flush=True)
                        return sid
                    print('Sessione già alimentata. Attendo un nuovo avvio.', flush=True)
        time.sleep(0.5)


def session_status(sid):
    data = call('/api/realtime/status')
    if data['session_id'] != sid:
        raise SessionStopped('La sessione è cambiata.')
    if data.get('error') or data['statistics'].get('failed'):
        raise RuntimeError(data.get('error') or 'Errore del motore real-time.')
    if not data['running']:
        raise SessionStopped('Monitoraggio arrestato dalla dashboard.')
    return data


def sleep_until(epoch, sid, *, countdown=False):
    # Durante le pause lunghe rispondi allo stop senza attendere la fine del minuto.
    while True:
        remaining = epoch - time.time()
        if countdown and remaining > 0:
            print(f'Attendo il prossimo minuto. Primo invio tra {remaining:.0f} s.    ', end='\r', flush=True)
        if remaining <= 1:
            time.sleep(max(0, remaining))
            return
        time.sleep(1)
        state = call('/api/realtime/collector')
        if not state['running'] or state['session_id'] != sid:
            session_status(sid)


def send_batch(sid, batch, count):
    payload = ''.join(json.dumps(r, separators=(',', ':')) + '\n' for r in batch).encode()
    try:
        ack = call('/api/realtime/ingest', payload, {
            'Content-Type': 'application/x-ndjson', 'X-Realtime-Session': sid})
    except HTTPError as exc:
        if exc.code == 409:
            session_status(sid)
        raise
    count += len(batch)
    stats = ack['statistics']
    if (ack['session_id'] != sid or stats['accepted'] != count
            or any(stats.get(k, 0) for k in ('late', 'future', 'invalid_rows'))):
        raise RuntimeError(f'Ingestione non completa o altro collector attivo: {stats}')
    return count


def replay(sid, names, loaded, repeat):
    data = session_status(sid)
    if data['statistics']['valid_events'] or data['statistics']['invalid_rows']:
        raise RuntimeError('La sessione ha già ricevuto dati. Usa un solo replay per volta.')

    # Parti da una finestra intera, senza recuperare i secondi già trascorsi.
    first = (int(time.time()) // 60 + 1) * 60
    print(f"Demo pronta. Inizio alle {datetime.fromtimestamp(first):%H:%M:%S} (ora locale).", flush=True)
    sleep_until(first, sid, countdown=True)
    print(' ' * 68, end='\r', flush=True)
    count = 0
    sequence = names * repeat
    for i, name in enumerate(sequence):
        _, rows, origin = loaded[name]
        start = first + 60*i
        print(f'[{i+1}/{len(sequence)}] {name}: {len(rows)} record, alert alla chiusura del minuto.', flush=True)
        # Al massimo 250 ms di dati per richiesta, indipendentemente da quanto
        # tempo il programma è rimasto in attesa del pulsante.
        batches = defaultdict(list)
        for j, row in enumerate(rows):
            offset = row['ts'] - origin
            ts = round(start + offset, 6)
            batches[int(offset * 4)].append(dict(row, ts=ts, uid=f'DEMOV2-{sid}-{i}-{j}'))
        previous_pending = i > 0
        for batch in batches.values():
            due = batch[-1]['ts']
            sleep_until(due, sid)
            # Dopo una sospensione del PC non svuotare in blocco i dati arretrati.
            if time.time() > due + 0.6:
                raise RuntimeError('Invio in ritardo. Replay interrotto per evitare invii in blocco. Riavvia la demo.')
            count = send_batch(sid, batch, count)

            # Il server chiude il minuto precedente dopo 1 s di tolleranza.
            # Controllalo mentre il minuto corrente è già in corso, senza
            # ritardare i primi invii di ogni finestra.
            if previous_pending and due >= start + 2:
                previous = sequence[i - 1]
                check_window(sid, previous, start - 60, len(loaded[previous][1]))
                previous_pending = False
        if previous_pending:
            previous = sequence[i - 1]
            check_window(sid, previous, start - 60, len(loaded[previous][1]))
    check_window(sid, sequence[-1], start, len(rows))
    print(f'PASS demo: {count} record accettati, tutti gli alert attesi verificati.', flush=True)


def check_window(sid, name, start, expected_count):
    end = start + 60
    sleep_until(end + 1, sid)
    while True:
        data = session_status(sid)
        closed = next((w for w in data['closed_windows']
                       if w['window_start_epoch'] == start and not w.get('partial_window')), None)
        if closed is not None:
            break
        if time.time() >= end + 12:
            raise RuntimeError(f'{name}: finestra non chiusa entro il tempo previsto.')
        time.sleep(.2)
    if closed['event_count'] != expected_count:
        raise RuntimeError(f'{name}: conteggio finestra differente da quello atteso.')
    alerts = [a for a in data['alerts'] if datetime.fromisoformat(a['window_start']).timestamp() == start]
    verify(name, alerts)
    print(f'PASS real-time — {name}', flush=True)
    show(alerts)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scenario',choices=list(SCENARIOS),default='all')
    p.add_argument('--check-only',action='store_true',help='Verifica gli alert via API batch, senza avviare il real-time.')
    p.add_argument('--repeat',type=int,choices=range(1,6),default=1)
    args=p.parse_args()
    sid = None
    try:
        file, rows = load(args.scenario)
        if not args.check_only:
            sid = wait_for_start()
        print('Preflight: analisi batch senza salvataggio.',flush=True)
        batch_check(args.scenario, file, verbose=args.check_only)
        if not args.check_only:
            loaded = split_windows(args.scenario,file,rows)
            replay(sid, list(loaded), loaded, args.repeat)
        return 0
    except SessionStopped as exc:
        print(exc)
        return 0
    except KeyboardInterrupt:
        print('\nDemo interrotta.')
        return 130
    except (HTTPError,URLError,OSError,ValueError,RuntimeError,KeyError) as exc:
        print(f'Errore: {exc}',flush=True)
        if isinstance(exc,HTTPError):
            print(exc.read().decode('utf-8',errors='replace'))
        return 1
    finally:
        if sid:
            print('Se la sessione è ancora attiva, premi Arresta monitoraggio nella dashboard.', flush=True)

if __name__=='__main__':
    raise SystemExit(main())
