"""Demo deterministica di record sintetici Zeek, solo verso il backend locale."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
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


def batch_check(name, file):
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
    show(result['alerts'])


def session_status(sid):
    data = call('/api/realtime/status')
    if data['session_id'] != sid or not data['running'] or data.get('error') or data['statistics'].get('failed'):
        raise RuntimeError(f"Sessione interrotta o sostituita: {data.get('error')}")
    return data


def sleep_until(epoch):
    time.sleep(max(0, epoch-time.time()))


def replay(names, loaded, repeat):
    if call('/api/realtime/status')['running']:
        raise RuntimeError('Arresta il monitoraggio precedente dalla dashboard prima di avviare la demo.')
    form = urlencode({'mode':'http_push','local_subnets':SUBNET,'enable_br004':'true'}).encode()
    started = call('/api/realtime/start', form, {'Content-Type':'application/x-www-form-urlencoded'})
    sid = started['session_id']
    first = (int(time.time()+2)//60+1)*60
    count = 0
    sequence = names * repeat
    try:
        print(f'Prima finestra tra {max(0,first-time.time()):.0f} s. Apri Monitoraggio Real-Time nella dashboard.', flush=True)
        for i,name in enumerate(sequence):
            _, rows, origin = loaded[name]
            start = first+60*i
            end = start+60
            sleep_until(start)
            session_status(sid)
            print(f'[{i+1}/{len(sequence)}] {name}: {len(rows)} record, alert alla chiusura della finestra.', flush=True)
            # Keep each original interarrival interval. Group HTTP requests in quarter-second bins.
            batches = defaultdict(list)
            for j,row in enumerate(rows):
                offset = row['ts']-origin
                ts = round(start+offset,6)
                batches[int(offset*4)].append(dict(row,ts=ts,uid=f'DEMOV2-{sid}-{i}-{j}'))
            for _,batch in sorted(batches.items()):
                sleep_until(max(r['ts'] for r in batch))
                if time.time() >= end+0.65:
                    raise RuntimeError('Invio in ritardo: finestra quasi chiusa. Ripeti senza altri carichi.')
                payload = ''.join(json.dumps(r,separators=(',',':'))+'\n' for r in batch).encode()
                ack = call('/api/realtime/ingest', payload, {'Content-Type':'application/x-ndjson','X-Realtime-Session':sid})
                count += len(batch)
                stats = ack['statistics']
                if stats['accepted'] != count or any(stats.get(k,0) for k in ('late','future','invalid_rows')):
                    raise RuntimeError(f'Ingestione non completa: {stats}')
            sleep_until(end+1)
            while True:
                data = session_status(sid)
                closed = next((w for w in data['closed_windows'] if w['window_start_epoch']==start and not w.get('partial_window')),None)
                if closed is not None:
                    break
                if time.time() >= end+12:
                    raise RuntimeError(f'{name}: finestra non chiusa entro il tempo previsto.')
                time.sleep(.2)
            if closed['event_count'] != len(rows):
                raise RuntimeError(f'{name}: conteggio finestra differente da quello atteso.')
            alerts = [a for a in data['alerts'] if datetime.fromisoformat(a['window_start']).timestamp()==start]
            verify(name,alerts)
            print(f'PASS real-time — {name}', flush=True)
            show(alerts)
        print(f'PASS demo: {count} record accettati, tutti gli alert attesi verificati.',flush=True)
    finally:
        # Never stop a different session and never save records to PostgreSQL.
        try:
            current = call('/api/realtime/status')
            if current['session_id']==sid and current['running']:
                call('/api/realtime/stop?flush=false',b'')
        except (HTTPError,URLError,OSError,ValueError) as exc:
            print(f'Controlla manualmente lo stato della sessione: {exc}',flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scenario',choices=list(SCENARIOS),default='all')
    p.add_argument('--check-only',action='store_true',help='Verifica gli alert via API batch, senza avviare il real-time.')
    p.add_argument('--repeat',type=int,choices=range(1,6),default=1)
    args=p.parse_args()
    try:
        file, rows = load(args.scenario)
        print('Preflight: analisi batch senza salvataggio.',flush=True)
        batch_check(args.scenario,file)
        if not args.check_only:
            loaded = split_windows(args.scenario,file,rows)
            replay(list(loaded),loaded,args.repeat)
        return 0
    except KeyboardInterrupt:
        print('\nDemo interrotta.')
        return 130
    except (HTTPError,URLError,OSError,ValueError,RuntimeError,KeyError) as exc:
        print(f'Errore: {exc}',flush=True)
        if isinstance(exc,HTTPError):
            print(exc.read().decode('utf-8',errors='replace'))
        return 1

if __name__=='__main__':
    raise SystemExit(main())
