"""N01 through actual HTTP ingestion and 1 s status polling (no browser rendering).

Batch oracle is computed via the existing /api/analyze endpoint with the same
retimed fixture, outside timing. Only use the provided synthetic test fixture.
"""
import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

if __package__:
    from .api_auth import authenticated_headers
else:
    from api_auth import authenticated_headers
import uuid


def call(base, path, body=None, headers=None, timeout=30):
    with urlopen(Request(base + path, data=body, headers=authenticated_headers(headers)), timeout=timeout) as response:
        return json.load(response)


def key(alert):
    return (alert['analysis_scope'], alert['host_ip'], alert['traffic_direction'], alert['window_start'], alert['window_end'])


def oracle(base, lines, subnet):
    boundary = uuid.uuid4().hex
    sep = ('--'+boundary+'\r\n').encode()
    body = (sep + b'Content-Disposition: form-data; name="local_subnets"\r\n\r\n' + subnet.encode() + b'\r\n'
            + sep + b'Content-Disposition: form-data; name="file"; filename="n01.log"\r\nContent-Type: application/octet-stream\r\n\r\n'
            + b''.join(lines) + b'\r\n--' + boundary.encode() + b'--\r\n')
    return call(base, '/api/analyze', body, {'Content-Type': 'multipart/form-data; boundary='+boundary}, 90)


def assess(expected, delivered, stats, ack_by_end, duplicate, duration, closed):
    count = 50*duration
    matches = set(delivered) == set(expected) and not duplicate
    on_time = sum(k in delivered and 0 <= delivered[k] <= 5 for k in expected)
    fraction = on_time/len(expected) if expected else None
    loss_free = (all(stats.get(k)==count for k in ('valid_events','accepted','processed_events'))
                 and all(stats.get(k)==0 for k in ('late','future','invalid_rows','buffered_events'))
                 and stats.get('closed_windows')==duration//60 and not stats.get('failed')
                 and len(closed)==duration//60 and not any(w.get('partial_window') for w in closed))
    passed = duration==600 and matches and loss_free and ack_by_end==count and fraction is not None and fraction>=.95
    return {'status': 'PASS_HTTP_REPLAY' if passed else 'SMOKE_ONLY' if duration!=600 else 'FAIL_OR_INCONCLUSIVE',
            'n01_http_replay_pass': passed,'scheduled_events':count,'acknowledged_by_deadline':ack_by_end,
            'expected_alerts':len(expected),'delivered_alerts':len(delivered),'missing_alerts':len(set(expected)-set(delivered)),
            'unexpected_alerts':len(set(delivered)-set(expected)), 'duplicate_alerts_in_snapshot':duplicate,
            'alerts_within_5_seconds':on_time,'fraction_within_5_seconds':fraction,
            'max_alert_latency_seconds':max(delivered.values(),default=None),'no_event_loss':loss_free,
            'batch_equivalent_alert_keys':matches,'statistics':stats}


def run(args):
    base = 'http://127.0.0.1:'+('5173' if args.via_frontend else '8000')
    duration=args.duration_seconds
    source=args.input.read_bytes()
    rows=[json.loads(line) for line in source.splitlines() if line.strip()]
    if not rows: raise ValueError('Dataset vuoto')
    status=call(base,'/api/realtime/status')
    if status['running']: raise RuntimeError('Arresta la sessione precedente prima del benchmark.')
    epoch=((int(time.time())+15)//60+1)*60
    lines=[(json.dumps(dict(rows[i%len(rows)],ts=epoch+i/50,uid=f'http-replay-{i}'),separators=(',',':'),allow_nan=False)+'\n').encode() for i in range(50*duration)]
    batch=oracle(base,lines,args.subnet)
    if batch['summary']['valid_events']!=len(lines): raise RuntimeError('Oracle batch incompleto')
    expected={key(a) for a in batch['alerts']}
    versions={v for a in batch['alerts'] for v in a.get('model_versions',[])}
    if not versions or any(not v.startswith('iforest-v3-') for v in versions):
        raise RuntimeError('Verifica che il batch usi v3 e che il dataset generi alert ML.')
    form=urlencode({'mode':'http_push','local_subnets':args.subnet,'enable_br004':'true'}).encode()
    started=call(base,'/api/realtime/start',form,{'Content-Type':'application/x-www-form-urlencoded'})
    sid=started['session_id']; delivered={}; seen_ids={}; duplicate=0; ack_by_end=0; closed=[]
    anchor=time.monotonic(); wall=time.time()
    def now(): return wall+time.monotonic()-anchor
    def poll():
        nonlocal duplicate,closed
        data=call(base,'/api/realtime/status')
        observed=now()
        if data['session_id']!=sid or not data['running'] or data.get('error'):
            raise RuntimeError(f"Sessione interrotta: {data.get('error')}")
        keys=[key(a) for a in data['alerts']]
        duplicate=max(duplicate,len(keys)-len(set(keys)))
        for a,k in zip(data['alerts'],keys):
            if k not in delivered:
                delivered[k]=observed-datetime.fromisoformat(a['window_end']).timestamp()
                seen_ids[k]=a['id']
            elif a['id']!=seen_ids[k]: duplicate=max(duplicate,1)
        closed=data['closed_windows']
        return data
    try:
        if now()>=epoch: raise RuntimeError('Preparazione oltre il minuto previsto: rilancia il benchmark.')
        print(f'Avvio al prossimo minuto UTC pianificato; {len(lines)} eventi, 50/s, {duration}s.',flush=True)
        time.sleep(max(0,epoch-now()))
        next_poll=epoch
        for i in range(0,len(lines),5):
            end=min(i+5,len(lines)); due=epoch+(end-1)/50
            time.sleep(max(0,due-now()))
            call(base,'/api/realtime/ingest',b''.join(lines[i:end]),{'Content-Type':'application/x-ndjson','X-Realtime-Session':sid})
            if now()<=epoch+duration: ack_by_end+=end-i
            if now()>=next_poll:
                data=poll();next_poll=now()+1
                if i%3000<100: print(f"Inviati {end}/{len(lines)}; finestre {data['statistics']['closed_windows']}",flush=True)
        # Do not use manual flush to manufacture on-time detections.
        final=poll()
        while now()<epoch+duration+6:
            time.sleep(.25);final=poll()
        report=assess(expected,delivered,final['statistics'],ack_by_end,duplicate,duration,closed)
        actual_versions={v for a in final['alerts'] for v in a.get('model_versions',[])}
        report.update(schema='n01-http-replay-1',source_sha256=hashlib.sha256(source).hexdigest(),
                      rate_events_per_second=50,duration_seconds=duration,via_frontend_proxy=args.via_frontend,
                      batch_model_versions=sorted(versions),realtime_model_versions=sorted(actual_versions),
                      windows=closed,note='Real HTTP replay; polling observation, no physical capture, rendering or DB latency. Session not persisted.')
        if actual_versions!=versions:
            report['n01_http_replay_pass']=False;report['status']='FAIL_MODEL_MISMATCH'
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8')
        print(json.dumps({k:v for k,v in report.items() if k!='windows'},indent=2))
        return report
    finally:
        # Do not stop a different session if the user intervened.
        try:
            current=call(base,'/api/realtime/status')
            if current['session_id']==sid: call(base,'/api/realtime/stop?flush=false',b'')
        except Exception as exc:
            print('Arresta manualmente la sessione se ancora attiva:',exc)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True)
    p.add_argument('--subnet',required=True)
    p.add_argument('--duration-seconds',type=int,choices=[60,600],default=600)
    p.add_argument('--via-frontend',action='store_true')
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();result=run(args)
    if args.duration_seconds==600 and not result['n01_http_replay_pass']: raise SystemExit(1)

if __name__=='__main__': main()
