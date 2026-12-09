"""Local Windows agent. Run once with the launcher, capture only after an explicit UI start.
No capture file or temporary conn.log: PCAP and JSON pass through binary pipes.
Only authorized IPv4 traffic. Promiscuous capture is requested only in network mode. HTTP is loopback-only.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from urllib.request import Request, urlopen

if __package__:
    from .api_auth import authenticated_headers
else:
    from api_auth import authenticated_headers

ROOT = Path(__file__).resolve().parents[1]
BASE = 'http://127.0.0.1:8000/api/realtime'
LOCK = ROOT / 'collector' / '.collector.lock'
MAX_QUEUE = 4096
CONN_KEYS = {'ts', 'uid', 'id.orig_h', 'id.resp_h', 'proto', 'conn_state'}
KEEP_KEYS = CONN_KEYS | {'id.orig_p', 'id.resp_p', 'duration', 'orig_bytes', 'resp_bytes'}


def http(path, data=None, sid=None, content_type='application/json'):
    headers = {'X-Local-Collector': '1'}
    if data is not None: headers['Content-Type'] = content_type
    if sid:
        headers['X-Realtime-Session'] = sid
    with urlopen(Request(BASE + path, data=data, headers=authenticated_headers(headers)), timeout=5) as res:
        return json.load(res)


def network_subnets(subnets):
    networks = tuple(ipaddress.IPv4Network(s, strict=False) for s in subnets)
    if not networks:
        raise ValueError('Indica almeno una subnet IPv4.')
    return networks


def capture_filter(host, scope='host', subnets=()):
    """Only IPv4 with at least one endpoint in the explicitly selected scope."""
    if scope == 'host':
        return f"ip and host {ipaddress.IPv4Address(host)}"
    if scope != 'network':
        raise ValueError('Ambito di cattura sconosciuto.')
    return 'ip and (' + ' or '.join(f'net {n}' for n in network_subnets(subnets)) + ')'


def capture_args(dumpcap, device, host, scope='host', subnets=()):
    bpf = capture_filter(host, scope, subnets)
    # -p disables promiscuous mode. Network capture requests the default mode;
    # it cannot overcome switch/AP isolation or encryption.
    return [dumpcap, '-i', device, *(['-p'] if scope == 'host' else []),
            '-f', bpf, '-F', 'pcap', '-w', '-', '-q']


def conn_line(raw, host, scope='host', networks=()):
    """Filter Zeek stdout to conn records only; retain original timestamp/fields."""
    try:
        row = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(row, dict) or not CONN_KEYS.issubset(row):
        return None
    try:
        endpoints = tuple(ipaddress.IPv4Address(row[k]) for k in ('id.orig_h', 'id.resp_h'))
    except (ValueError, TypeError):
        return None
    if scope == 'host':
        if ipaddress.IPv4Address(host) not in endpoints:
            return None
    elif scope == 'network':
        if not any(ip in net for ip in endpoints for net in networks):
            return None
    else:
        raise ValueError('Ambito di cattura sconosciuto.')
    return (json.dumps({k: v for k, v in row.items() if k in KEEP_KEYS},
                       separators=(',', ':'), allow_nan=False) + '\n').encode()


def selected(command, sid):
    return command.get('running') and command.get('mode') == 'windows_live' and command.get('session_id') == sid


def validate_subnet(command, host):
    address = ipaddress.IPv4Address(host)
    if not any(address in ipaddress.ip_network(s, strict=False) for s in command['local_subnets']):
        raise ValueError(f'IP del collector {host} fuori dalle subnet impostate nella dashboard.')


def parse_interfaces(devices, adapters):
    """Join Dumpcap NPF GUIDs to Windows IPv4 addresses; never match by list position."""
    if isinstance(adapters, dict): adapters = [adapters]
    result = []
    for line in devices.splitlines():
        match = re.match(r'^\s*(\d+)\.\s+(\\Device\\NPF_\{[0-9a-f-]{36}\})(?:\s+\((.*)\))?\s*$', line, re.I)
        if not match: continue  # no loopback, extcap or remote capture sources
        number, device, label = match.groups()
        guid = device.split('{', 1)[1].rstrip('}').lower()
        for adapter in adapters:
            if str(adapter.get('guid', '')).strip('{}').lower() != guid: continue
            host = ipaddress.IPv4Address(adapter['ip']) if adapter.get('ip') else None
            if host is not None and (host.is_loopback or host.is_multicast or host.is_unspecified): continue
            result.append({'number': int(number), 'device': device,
                           'name': str(label or adapter.get('name') or device)[:200], 'host_ip': str(host) if host is not None else None})
    return sorted({(x['device'], x['host_ip']): x for x in result}.values(), key=lambda x: (x['number'], x['host_ip'] or ''))


def windows_inventory(adapters):
    """List Windows adapters without opening Npcap or requesting elevation.

    Display numbers are local inventory ordinals, not dumpcap -D indices.
    Capture always uses the stable NPF GUID; unsupported adapters may fail
    at capture start and are reported by the existing error path.
    """
    if isinstance(adapters, dict):
        adapters = [adapters]
    if not isinstance(adapters, list):
        raise ValueError('Inventario Windows non valido.')
    rows = {}
    for adapter in adapters:
        try:
            guid = uuid.UUID(str(adapter['guid']).strip('{}'))
            host = ipaddress.IPv4Address(adapter['ip']) if adapter.get('ip') else None
            index = int(adapter['index'])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if host is not None and (host.is_loopback or host.is_multicast or host.is_unspecified):
            continue
        device = r'\Device\NPF_' + '{' + str(guid) + '}'
        key = (device, str(host) if host is not None else None)
        rows[key] = (index, {'device': device, 'name': str(adapter.get('name') or device)[:200],
                              'host_ip': key[1]})
    ordered = sorted(rows.values(), key=lambda item: (item[0], item[1]['device'], item[1]['host_ip'] or ''))
    numbers = {}
    result = []
    for _, row in ordered:
        numbers.setdefault(row['device'], len(numbers) + 1)
        result.append(dict(row, number=numbers[row['device']]))
    return result


def enumerate_interfaces(dumpcap, background=False):
    # Deliberately do not run dumpcap -D: Npcap in Admin-only mode requests
    # UAC for processes opening capture handles, including enumeration.
    # This refresh is unprivileged; only run_capture launches Dumpcap.
    options = {'creationflags': subprocess.CREATE_NO_WINDOW} if background else {}
    script = r"""$rows = @(Get-NetAdapter -IncludeHidden | Where-Object Status -eq 'Up' | ForEach-Object {
        $a = $_; $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object AddressState -eq 'Preferred'); if ($ips.Count -eq 0) {
            [PSCustomObject]@{guid=$a.InterfaceGuid.ToString();name=$a.Name;ip=$null;index=$a.ifIndex}
        } else { $ips | ForEach-Object {
            [PSCustomObject]@{guid=$a.InterfaceGuid.ToString();name=$a.Name;ip=$_.IPAddress;index=$a.ifIndex}
        } }
    }); ConvertTo-Json -InputObject $rows -Compress"""
    raw = subprocess.check_output(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                                  timeout=8, text=True, errors='replace', stdin=subprocess.DEVNULL, **options)
    return windows_inventory(json.loads(raw))


def resolve_interface(command, entries):
    requested = command.get('capture_interface') or {}
    for entry in entries:
        if (entry['device'].lower(), entry['host_ip']) == (str(requested.get('device','')).lower(), requested.get('host_ip')):
            scope = command.get('capture_scope') or 'host'
            if scope == 'host':
                if entry['host_ip'] is None: raise ValueError('La cattura del PC richiede un IPv4.')
                validate_subnet(command, entry['host_ip'])
            elif scope == 'network':
                network_subnets(command['local_subnets'])
            else:
                raise ValueError('Ambito di cattura sconosciuto.')
            return entry
    raise ValueError('Interfaccia o IPv4 non più disponibile. Seleziona nuovamente la scheda nella dashboard.')


def report(sid, state, counters, message=''):
    return http('/collector', json.dumps({'state': state,
        'captured_bytes': counters['bytes'], 'zeek_records': counters['records'],
        'message': message[:500]}).encode(), sid)


def run_capture(command, dumpcap, background=False):
    sid = command['session_id']
    proc_options = {'creationflags': subprocess.CREATE_NO_WINDOW, 'stderr': sys.stderr} if background else {}
    counters = {'bytes': 0, 'records': 0}
    stop = threading.Event()
    errors = queue.Queue()
    lines = queue.Queue(maxsize=MAX_QUEUE)
    name = 'log-analyzer-agent-' + uuid.uuid4().hex[:12]
    capture = zeek = None
    threads = []
    try:
        report(sid, 'starting', counters)
        cfg = resolve_interface(command, enumerate_interfaces(dumpcap, background))
        host = cfg['host_ip']
        scope = command.get('capture_scope') or 'host'
        subnets = command['local_subnets']
        networks = network_subnets(subnets) if scope == 'network' else ()
        image = subprocess.check_output(['docker', 'compose', 'images', '-q', 'backend'], cwd=ROOT, timeout=8, text=True, stdin=subprocess.DEVNULL, **proc_options).strip().splitlines()
        if len(set(image)) != 1 or not image[0]:
            raise RuntimeError('Immagine backend assente: ricostruisci Log Analyzer.')
        if not selected(http('/collector'), sid):
            return
        # Explicit -i keeps STDIN open; --network none isolates Zeek's own network.
        # Do not keep container stdout logs on disk. All Zeek log streams go to
        # stdout; conn_line() keeps only the required connection metadata.
        zeek = subprocess.Popen(['docker', 'run', '--rm', '-i', '--network', 'none',
            '--log-driver', 'none', '--name', name, '--entrypoint', '/opt/zeek/bin/zeek', image[0],
            '-C', '-r', '-', 'LogAscii::use_json=T', 'LogAscii::output_to_stdout=T',
            'Pcap::bufsize_offline_bytes=1', 'Log::write_buffer_size=1', 'Log::flush_interval=0.25sec'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=ROOT, **proc_options)
        capture = subprocess.Popen(capture_args(dumpcap, cfg['device'], host, scope, subnets), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd=ROOT, **proc_options)

        def pump():
            try:
                while not stop.is_set():
                    block = capture.stdout.read1(65536)
                    if not block:
                        break
                    counters['bytes'] += len(block)
                    zeek.stdin.write(block)
                    zeek.stdin.flush()
            except Exception as exc:
                if not stop.is_set(): errors.put(exc)
            finally:
                try: zeek.stdin.close()
                except OSError: pass

        def read_zeek():
            try:
                while not stop.is_set():
                    raw = zeek.stdout.readline(1024 * 1024 + 1)
                    if not raw:
                        break
                    if len(raw) > 1024 * 1024:
                        raise RuntimeError('Record Zeek troppo grande.')
                    data = conn_line(raw, host, scope, networks)
                    if data:
                        lines.put(data, timeout=2)
                        counters['records'] += 1
            except Exception as exc:
                if not stop.is_set(): errors.put(exc)

        threads = [threading.Thread(target=pump, daemon=True), threading.Thread(target=read_zeek, daemon=True)]
        for th in threads: th.start()
        report(sid, 'capturing', counters)
        print(f'Cattura richiesta dalla dashboard: {scope}, {host}, interfaccia {cfg["number"]}', flush=True)
        next_poll = 0
        while True:
            now = time.monotonic()
            if now >= next_poll:
                if not selected(http('/collector'), sid):
                    return
                report(sid, 'capturing', counters)
                next_poll = now + 1
            if not errors.empty():
                raise errors.get_nowait()
            if capture.poll() is not None:
                raise RuntimeError(f'Dumpcap terminato (codice {capture.returncode}). Controlla Npcap e interfaccia.')
            if zeek.poll() is not None:
                raise RuntimeError(f'Zeek terminato (codice {zeek.returncode}). Controlla Docker e il log del launcher.')
            try:
                batch = [lines.get(timeout=.1)]
            except queue.Empty:
                continue
            while len(batch) < 50:
                try: batch.append(lines.get_nowait())
                except queue.Empty: break
            data = b''.join(batch)
            if len(data) > 1024*1024:
                raise RuntimeError('Batch collector troppo grande.')
            # No retry: ambiguous delivery must not cause duplicates.
            http('/ingest', data, sid, 'application/x-ndjson')
    except Exception as exc:
        print(f'Collector: {exc}', flush=True)
        try: report(sid, 'error', counters, str(exc))
        except Exception: pass  # stale or disconnected session: server heartbeat expires
    finally:
        stop.set()
        if capture is not None:
            if capture.poll() is None: capture.terminate()
            try: capture.wait(timeout=3)
            except subprocess.TimeoutExpired: capture.kill(); capture.wait()
        if zeek is not None:
            # Terminate only our own container and the attached CLI; no PCAP file.
            try:
                zeek.wait(timeout=3)
            except subprocess.TimeoutExpired:
                zeek.terminate()
                try: zeek.wait(timeout=3)
                except subprocess.TimeoutExpired: zeek.kill(); zeek.wait()
            try:
                subprocess.run(['docker', 'rm', '-f', name], cwd=ROOT, timeout=5, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                    creationflags=proc_options.get("creationflags", 0))
            except (OSError, subprocess.TimeoutExpired): pass
        for th in threads: th.join(timeout=1)
        print('Cattura terminata; in attesa di una nuova sessione.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configure', action='store_true')
    parser.add_argument('--configure-only', action='store_true')
    parser.add_argument('--background', action='store_true')
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Questo agente è destinato a Windows.')
    import msvcrt
    if args.background:
        # pythonw has no console; make diagnostics available in a local file.
        log = (ROOT / 'collector' / '.collector-agent.log').open('a', encoding='utf-8', buffering=1)
        sys.stdout = sys.stderr = log
    dumpcap = shutil.which('dumpcap') or str(Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Wireshark/dumpcap.exe')
    if not Path(dumpcap).is_file(): parser.error('Installa Wireshark con Npcap.')
    if not shutil.which('docker'): parser.error('Docker CLI non trovata.')
    # Windows releases the file lock automatically on exit; prevent two agents.
    with LOCK.open('a+b') as lock:
        if lock.tell() == 0: lock.write(b'0'); lock.flush()
        lock.seek(0)
        try: msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError: parser.error('Agente già avviato. Usa la finestra del launcher esistente.')
        if args.configure or args.configure_only:
            print(json.dumps(enumerate_interfaces(dumpcap), indent=2, ensure_ascii=False))
        if args.configure_only:
            return
        print('Agente pronto. Inventario Windows senza Npcap; numeri locali, selezione per nome/GUID. Nessuna cattura fino al clic.', flush=True)
        if not args.background:
            webbrowser.open('http://localhost:5173')
        last = None
        next_inventory = 0.0
        while True:
            try:
                if time.monotonic() >= next_inventory:
                    entries = enumerate_interfaces(dumpcap, args.background)
                    http('/interfaces', json.dumps(entries).encode())
                    next_inventory = time.monotonic() + 8
                command = http('/collector')
            except Exception as exc:
                print(f'Inventario/connessione: {exc}', flush=True)
                time.sleep(2); continue
            sid = command.get('session_id')
            if sid and sid != last and selected(command, sid):
                last = sid
                run_capture(command, dumpcap, background=args.background)
                next_inventory = 0.0
            else:
                time.sleep(.5)


if __name__ == '__main__':
    try: main()
    except KeyboardInterrupt: print('\nAgente arrestato.')
