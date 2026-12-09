"""Local-only Zeek JSONL collector and controlled replay (stdlib only).

Start a Collector HTTP session in the dashboard first. Never send traffic
from interfaces or logs you are not authorized to monitor. No retry after an
ambiguous HTTP failure: the server may already have admitted that batch.
"""
import argparse
import ipaddress
import shutil
import subprocess
import tempfile
import uuid
import os
import json
from pathlib import Path
import time
from urllib.request import Request, urlopen

if __package__:
    from .api_auth import authenticated_headers
else:
    from api_auth import authenticated_headers

BASE = 'http://127.0.0.1:8000/api/realtime'


def request(path, data=None, session=None):
    headers = {'Content-Type': 'application/x-ndjson'} if data is not None else {}
    if session:
        headers['X-Realtime-Session'] = session
    with urlopen(Request(BASE + path, data=data, headers=authenticated_headers(headers)), timeout=10) as response:
        return json.load(response)


def session_id():
    status = request('/status')
    if not status['running'] or status['mode'] != 'http_push':
        raise RuntimeError('Avvia prima Collector locale / replay HTTP dalla dashboard.')
    print('Sessione:', status['session_id'], 'subnet:', status['local_subnets'], flush=True)
    return status['session_id']


def send(batch, session):
    if batch:
        response = request('/ingest', b''.join(batch), session)
        stats = response['statistics']
        print(f"Ricevuti={stats['valid_events']} accettati={stats['accepted']} tardivi={stats['late']}", flush=True)


def replay(path, session, rate, seconds):
    with path.open(encoding='utf-8-sig') as source:
        rows = [json.loads(line) for line in source if line.strip()]
    if not rows:
        raise ValueError('File vuoto')
    total = int(rate * seconds)
    if total < 1:
        raise ValueError('Replay troppo breve')
    # Small batches (<= 50 records), paced by monotonic clock. Rewrite timestamps
    # only in replay; live records keep Zeek timestamps. Not a detection benchmark.
    start = time.monotonic()
    epoch = time.time()
    step = min(50, max(1, int(rate / 4)))
    for first in range(0, total, step):
        end = min(first + step, total)
        time.sleep(max(0, start + (end - 1) / rate - time.monotonic()))
        batch = []
        for i in range(first, end):
            row = dict(rows[i % len(rows)], ts=epoch + i / rate, uid=f'replay-{session}-{i}')
            batch.append((json.dumps(row, separators=(',', ':')) + '\n').encode())
        send(batch, session)
    print(f'Replay completato: {total} eventi inviati. Attendi la chiusura naturale della finestra o premi Arresta.', flush=True)


def tail(path, session, *, from_start=False, check_source=None):
    # Append-only, start at EOF if present; never replay historical records.
    # Each complete line sent once; stop on rotation/truncation/HTTP errors.
    offset = path.stat().st_size if path.exists() and not from_start else 0
    if offset:
        with path.open('rb') as f:
            f.seek(offset-1)
            if f.read(1) != b'\n':
                raise ValueError('Il file deve terminare con newline prima di iniziare.')
    identity = None
    last_check = 0
    pending = b''
    while True:
        if check_source:
            check_source()
        if time.monotonic() - last_check > 2:
            status = request('/status')
            if not status['running'] or status['session_id'] != session:
                print('Sessione arrestata o sostituita. Collector terminato.'); return
            last_check = time.monotonic()
        if not path.exists():
            if identity is not None or offset:
                raise RuntimeError('File rimosso; riavvia collector e sessione.')
            time.sleep(.2); continue
        with path.open('rb') as f:
            import os
            stat = os.fstat(f.fileno())
            current = (stat.st_dev, stat.st_ino)
            if (identity is not None and current != identity) or stat.st_size < offset:
                raise RuntimeError('File ruotato/troncato; riavvia collector e sessione.')
            identity = current
            f.seek(offset); data = f.read(64 * 1024); offset = f.tell()
        if data:
            complete = pending + data
            cut = complete.rfind(b'\n') + 1
            if cut > 1024 * 1024 or len(complete) - cut > 1024 * 1024:
                raise ValueError('Riga JSONL troppo grande')
            pending = complete[cut:]
            if cut:
                send([complete[:cut]], session)
        else:
            time.sleep(.2)



def windows_live(interface, host_ip, dumpcap, session):
    """Native Npcap capture -> binary PCAP pipe -> one-off Zeek container.

    This is a continuous PCAP stream, not per-file conversion. Only the
    explicitly selected host IP is captured, without promiscuous mode.
    No PCAP is written to disk. Temporary Zeek logs stay on the local spool.
    """
    host_ip = str(ipaddress.ip_address(host_ip))
    # Call from the repository root, not from an arbitrary working directory.
    if not Path('compose.yaml').is_file():
        raise ValueError('Esegui dalla root del progetto (compose.yaml).')
    executable = shutil.which(dumpcap) or (dumpcap if Path(dumpcap).is_file() else None)
    if not executable:
        raise FileNotFoundError('dumpcap non trovato. Installa Wireshark con Npcap.')
    if not shutil.which('docker'):
        raise FileNotFoundError('Docker CLI non trovata.')
    spool = Path('realtime_spool')
    spool.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='collector_', dir=spool))
    name = 'log-analyzer-collector-' + uuid.uuid4().hex[:12]
    capture = zeek = None
    try:
        # Avoid PowerShell's text pipeline: subprocess uses binary OS handles.
        capture = subprocess.Popen([executable, '-i', interface, '-p', '-f', f'host {host_ip}',
                                    '-P', '-w', '-', '-q'], stdout=subprocess.PIPE)
        zeek = subprocess.Popen(['docker', 'compose', 'run', '--rm', '--no-deps', '-T',
                                 '--name', name, 'backend', 'sh', '-c',
                                 f'cd /realtime_spool/{work.name} && exec zeek -C -r - LogAscii::use_json=T'],
                                stdin=capture.stdout)
        capture.stdout.close()
        print('Cattura locale avviata. Ctrl+C per fermarla; nessun PCAP salvato.', flush=True)

        def check_source():
            if capture.poll() is not None:
                raise RuntimeError(f'dumpcap terminato (codice {capture.returncode})')
            if zeek.poll() is not None:
                raise RuntimeError(f'Zeek terminato (codice {zeek.returncode})')
            if sum(p.stat().st_size for p in work.glob('*.log') if p.is_file()) > 128*1024*1024:
                raise RuntimeError('Limite dei log temporanei raggiunto')

        tail(work/'conn.log', session, from_start=True, check_source=check_source)
    finally:
        if capture is not None:
            if capture.poll() is None:
                capture.terminate()
            try:
                capture.wait(timeout=5)
            except subprocess.TimeoutExpired:
                capture.kill(); capture.wait()
        if zeek is not None:
            # EOF normally terminates Zeek. Force-clean only the uniquely named
            # one-off container created by this invocation, not the backend.
            try:
                zeek.wait(timeout=10)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                subprocess.run(['docker', 'rm', '-f', name], timeout=10,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                if zeek.poll() is None:
                    zeek.terminate(); zeek.wait(timeout=5)
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    replay_parser = sub.add_parser('replay')
    replay_parser.add_argument('--input', type=Path, required=True)
    replay_parser.add_argument('--rate', type=float, default=50)
    replay_parser.add_argument('--seconds', type=float, default=70)
    tail_parser = sub.add_parser('tail')
    tail_parser.add_argument('--input', type=Path, required=True)
    windows_parser = sub.add_parser('windows-live', help='Cattura della scheda Windows tramite dumpcap e Zeek in Docker (da verificare localmente)')
    windows_parser.add_argument('--interface', required=True, help='Numero interfaccia da dumpcap -D')
    windows_parser.add_argument('--host-ip', required=True, help='IP del proprio dispositivo sulla scheda selezionata')
    windows_parser.add_argument('--dumpcap', default=str(Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Wireshark/dumpcap.exe'))
    args = parser.parse_args()
    try:
        sid = session_id()
        if args.command == 'replay':
            if not 0 < args.rate <= 500 or not 0 < args.seconds <= 3600:
                parser.error('Rate: 0–500; durata: 0–3600 secondi, estremi inferiori esclusi.')
            replay(args.input, sid, args.rate, args.seconds)
        elif args.command == 'tail':
            tail(args.input, sid)
        else:
            windows_live(args.interface, args.host_ip, args.dumpcap, sid)
    except KeyboardInterrupt:
        print('\nCollector fermato. Arresta la sessione nella dashboard.')
    except Exception as exc:
        parser.exit(1, f'Collector interrotto: {exc}. Nessun reinvio automatico; verifica lo stato.\n')


if __name__ == '__main__':
    main()
