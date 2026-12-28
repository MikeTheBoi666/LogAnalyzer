"""Single local realtime session; serialize lifecycle and all engine operations."""
from __future__ import annotations

import ipaddress
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Callable

from app.session_events import SessionEvents
from app.analysis.realtime.realtime_service import RealtimeService

DEFAULT_SPOOL_FILE = Path('/realtime_spool/conn.log')
MAX_STORED_ALERTS = 500
MAX_STORED_WINDOWS = 120
MAX_RECENT_EVENTS = 100
MAX_CHUNK_BYTES = 1024 * 1024
MAX_LIVE_LOG_BYTES = 128 * 1024 * 1024


class RealtimeSessionManager:
    def __init__(self, model_dir: Path, formatter: Callable,
                 spool_root: Path = DEFAULT_SPOOL_FILE.parent):
        self._model_dir = Path(model_dir)
        self._formatter = formatter
        self._spool_root = Path(spool_root).resolve()
        self._lock = threading.Lock()
        # Never join workers while holding the data lock.
        self._lifecycle = threading.Lock()
        self._service = None
        self._session_id = ''
        self._mode = 'idle'
        self._source_label = ''
        self._collector = {}
        self._capture_interface = None
        self._capture_scope = None
        self._interfaces = []
        self._interfaces_at = None
        self._collector_heartbeat = 0.0
        self._local_subnets = []
        self._running = False
        self._started_at = self._stopped_at = None
        self._last_clock = 0.0
        self._error = None
        self._alerts = deque(maxlen=MAX_STORED_ALERTS)
        self._closed_windows = deque(maxlen=MAX_STORED_WINDOWS)
        self._recent_events = deque(maxlen=MAX_RECENT_EVENTS)
        self._events = None
        self._stop_event = threading.Event()
        self._threads = []
        self._zeek_proc = None
        self._temp_dir = None

    def _now_locked(self):
        self._last_clock = max(self._last_clock, time.time())
        return self._last_clock

    def _record_recent_locked(self, event):
        # Reuse the engine's normalized event, including late/future records.
        try:
            row = self._events.append(self._session_id, event)
        except sqlite3.Error as exc:
            raise RuntimeError(f"Archivio temporaneo delle connessioni non disponibile: {exc}") from exc
        self._recent_events.appendleft(row)

    def selected_events(self, session_id, through, excluded_through, toggled):
        """Read a fixed selection in chunks without holding the capture lock during SQL writes."""
        def check_session():
            if not session_id or session_id != self._session_id or self._events is None:
                raise RuntimeError("Sessione cambiata. Aggiorna la selezione.")
            if through > self._events.count:
                raise ValueError("Selezione oltre il totale della sessione.")

        with self._lock:
            check_session()
        if excluded_through > through or any(n < 1 or n > through for n in toggled):
            raise ValueError("Selezione delle connessioni non valida.")

        # Before the cutoff only manually reselected rows are needed.
        for n in sorted(n for n in toggled if n <= excluded_through):
            with self._lock:
                check_session()
                rows = self._events.read(n, n)
            yield from rows
        for first in range(excluded_through + 1, through + 1, 500):
            with self._lock:
                check_session()
                rows = self._events.read(first, min(through, first + 499))
            for row in reversed(rows):
                if row['sequence'] not in toggled:
                    yield row

    def close(self):
        self.stop_session(flush=False)
        with self._lock:
            if self._events is not None:
                self._events.close()
                self._events = None

    def _handle_closed_locked(self, closed, forced_at=None):
        for win in closed:
            partial = forced_at is not None and forced_at < win['window_end_epoch'] + self._service.windows.allowed_lateness
            formatted = self._formatter(win['alerts'], self._session_id)
            for alert in formatted:
                alert['partial_window'] = partial
                alert['realtime_session_id'] = self._session_id
                alert['capture_scope'] = self._capture_scope
                self._alerts.appendleft(alert)
            self._closed_windows.appendleft({
                'window_start_epoch': win['window_start_epoch'],
                'window_end_epoch': win['window_end_epoch'],
                'event_count': win['event_count'],
                'network_windows': win['network_windows'],
                'host_windows': win['host_windows'],
                'behavioral_alerts': win['behavioral_alerts'],
                'hybrid_alerts': len(formatted),
                'ml_statistics': win['ml_statistics'],
                'partial_window': partial,
                'available_at_epoch': time.time(),
            })

    def _ingest_locked(self, chunk):
        closed = self._service.ingest(chunk, self._now_locked(), on_event=self._record_recent_locked)
        self._handle_closed_locked(closed)

    def _fail_locked(self, exc):
        self._error = str(exc)
        self._running = False
        self._stopped_at = time.time()
        self._stop_event.set()
        # Do not leave live capture running after an error.
        if self._zeek_proc is not None and self._zeek_proc.poll() is None:
            try:
                self._zeek_proc.terminate()
            except OSError:
                pass

    def _spool_path(self, spool_path):
        candidate = Path(spool_path) if spool_path else self._spool_root / 'conn.log'
        candidate = candidate.resolve()
        if not candidate.is_relative_to(self._spool_root) or candidate.suffix != '.log':
            raise ValueError('Usa un file .log nella directory spool configurata.')
        if candidate.exists() and not candidate.is_file():
            raise ValueError('Lo spool deve essere un file regolare.')
        return candidate

    def update_interfaces(self, entries):
        """Store the agent's short-lived inventory, not packet contents."""
        if len(entries) > 128:
            raise ValueError('Troppe interfacce.')
        cleaned = []
        keys = set()
        for entry in entries:
            device = entry['device'].lower()
            if not re.fullmatch(r'\\device\\npf_\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}', device):
                raise ValueError('Identificatore Npcap non valido.')
            host = ipaddress.IPv4Address(entry['host_ip']) if entry['host_ip'] is not None else None
            if host is not None and (host.is_loopback or host.is_multicast or host.is_unspecified):
                raise ValueError('IPv4 locale non valido.')
            number, name = entry['number'], entry['name']
            if not 1 <= number <= 10000 or not 1 <= len(name) <= 200:
                raise ValueError('Interfaccia non valida.')
            key = f'{device}|{host or "no-ip"}'
            if key in keys:
                raise ValueError('Interfaccia duplicata.')
            keys.add(key)
            cleaned.append({'key': key, 'device': device, 'host_ip': str(host) if host is not None else None, 'number': number, 'name': name})
        with self._lock:
            self._interfaces = cleaned
            self._interfaces_at = time.monotonic()
        return {'ok': True}

    def _interfaces_fresh_locked(self):
        return self._interfaces_at is not None and time.monotonic() - self._interfaces_at < 30

    def _select_interface_locked(self, key, subnets, capture_scope):
        if not self._interfaces_fresh_locked():
            raise RuntimeError('Agente Windows non disponibile. Verifica l’avvio automatico.')
        selected = next((row for row in self._interfaces if row['key'] == key), None)
        if selected is None:
            raise ValueError('Seleziona un’interfaccia disponibile.')
        if capture_scope == 'host':
            if selected['host_ip'] is None or not any(ipaddress.IPv4Address(selected['host_ip']) in ipaddress.ip_network(n, strict=False) for n in subnets):
                raise ValueError('L’IPv4 dell’interfaccia selezionata non appartiene alle subnet indicate.')
        else:
            if not subnets or any(ipaddress.ip_network(n, strict=False).version != 4 for n in subnets):
                raise ValueError('Per la cattura di rete Windows indica esclusivamente subnet IPv4.')
        return dict(selected)

    def start_session(self, *, mode, local_subnets, interface='eth0',
                      spool_path=None, enable_br004=False, allowed_lateness=1.0,
                      capture_scope='host', network_authorized=False):
        if mode not in {'zeek_live', 'spool_tail', 'http_push', 'windows_live'}:
            raise ValueError('Modalità real-time non valida.')
        if capture_scope not in {'host', 'network'} or (mode != 'windows_live' and capture_scope != 'host'):
            raise ValueError('Ambito di cattura non valido per la sorgente selezionata.')
        if capture_scope == 'network' and not network_authorized:
            raise ValueError('Conferma di essere autorizzato a monitorare le subnet indicate.')
        with self._lifecycle:
            with self._lock:
                if self._running:
                    raise RuntimeError('Sessione già attiva: arrestala prima di avviarne un’altra.')
                capture_interface = self._select_interface_locked(interface, local_subnets, capture_scope) if mode == 'windows_live' else None
            self._stop_impl(flush=False)
            target = self._spool_path(spool_path) if mode == 'spool_tail' else None
            # Snapshot before thread launch; existing historical rows are skipped.
            offset = target.stat().st_size if target is not None and target.exists() else 0
            if target is not None and offset:
                with target.open('rb') as f:
                    f.seek(offset - 1)
                    if f.read(1) != b'\n':
                        raise ValueError('Lo spool esistente deve terminare con una nuova riga.')
            service = RealtimeService(local_subnets=local_subnets, model_dir=self._model_dir,
                                      enable_br004=enable_br004, allowed_lateness=allowed_lateness)
            proc = temp_dir = None
            try:
                if mode == 'zeek_live':
                    iface = (interface or 'eth0').strip()
                    if not iface or iface.startswith('-') or '/' in iface or '\x00' in iface:
                        raise ValueError('Interfaccia Zeek non valida.')
                    zeek = shutil.which('zeek')
                    if not zeek:
                        raise FileNotFoundError('Zeek non trovato nel container.')
                    temp_dir = Path(tempfile.mkdtemp(prefix='zeek_live_'))
                    target = temp_dir / 'conn.log'
                    # No unconsumed pipes. Limit capture to the selected interface.
                    proc = subprocess.Popen([zeek, '-C', '-i', iface, 'LogAscii::use_json=T'],
                                            cwd=temp_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    label = f'Zeek live (interfaccia container: {iface})'
                elif mode == 'spool_tail':
                    label = f'Collector spool: {target}'
                elif mode == 'windows_live':
                    scope_label = 'Rete IPv4 visibile' if capture_scope == 'network' else 'PC Windows'
                    label = f"{scope_label} — {capture_interface['number']}. {capture_interface['name']} ({capture_interface['host_ip'] or 'senza IPv4'})"
                else:
                    label = 'Collector HTTP /api/realtime/ingest'
                with self._lock:
                    try:
                        events = SessionEvents()
                    except sqlite3.Error as exc:
                        raise RuntimeError("Impossibile creare l’archivio temporaneo.") from exc
                    if self._events is not None:
                        self._events.close()
                    self._events = events
                    self._service = service
                    self._session_id = uuid.uuid4().hex
                    self._mode, self._source_label = mode, label
                    self._capture_interface = capture_interface
                    self._capture_scope = capture_scope if mode == "windows_live" else None
                    self._collector = {'state': 'waiting', 'captured_bytes': 0, 'zeek_records': 0} if mode == 'windows_live' else {}
                    self._collector_heartbeat = time.monotonic()
                    self._local_subnets = list(local_subnets)
                    self._started_at = self._last_clock = time.time()
                    self._stopped_at = self._error = None
                    self._alerts.clear(); self._closed_windows.clear(); self._recent_events.clear()
                    self._stop_event = threading.Event()
                    self._zeek_proc, self._temp_dir = proc, temp_dir
                    self._running = True
                    service.tick(self._last_clock)
                    self._threads = [threading.Thread(target=self._ticker_loop, daemon=True)]
                    if target is not None:
                        self._threads.append(threading.Thread(target=self._tail_loop, args=(target, offset), daemon=True))
                    for thread in self._threads:
                        thread.start()
            except Exception:
                if proc is not None and proc.poll() is None:
                    proc.kill(); proc.wait()
                if temp_dir is not None:
                    shutil.rmtree(temp_dir, ignore_errors=True)
                raise
            return self.get_status()

    def ingest_bytes(self, chunk, session_id=None):
        if not chunk or len(chunk) > MAX_CHUNK_BYTES or not chunk.endswith(b'\n'):
            raise ValueError('Invia da 1 byte a 1 MiB di righe JSONL complete, terminate da newline.')
        with self._lock:
            if not self._running or self._mode not in {'http_push', 'windows_live'}:
                raise RuntimeError('Avvia una sessione Collector HTTP prima di inviare eventi.')
            if session_id != self._session_id:
                raise RuntimeError('Sessione collector non corrispondente; riavvia il collector.')
            if self._mode == 'windows_live' and self._collector.get('state') != 'capturing':
                raise RuntimeError('Collector Windows non ancora attivo.')
            try:
                self._ingest_locked(chunk)
            except Exception as exc:
                self._fail_locked(exc)
                raise
            # Lightweight acknowledgement: polling is the status channel.
            return {'session_id': self._session_id, 'statistics': self._service.statistics()}

    def collector_command(self):
        """Small polling response; never expose network records to the agent."""
        with self._lock:
            return {'session_id': self._session_id, 'running': self._running,
                    'mode': self._mode, 'local_subnets': list(self._local_subnets),
                    'capture_interface': self._capture_interface, 'capture_scope': self._capture_scope}

    def collector_report(self, session_id, report):
        """Accept only reports for the explicitly requested local capture."""
        with self._lock:
            if not self._running or self._mode != 'windows_live' or session_id != self._session_id:
                raise RuntimeError('Sessione Windows non attiva o sostituita.')
            state = report['state']
            if state not in {'starting', 'capturing', 'error'}:
                raise ValueError('Stato collector non valido.')
            self._collector = dict(report)
            self._collector_heartbeat = time.monotonic()
            if state == 'error':
                self._fail_locked(report.get('message') or 'Collector locale interrotto.')
            return {'ok': True}

    def _ticker_loop(self):
        while not self._stop_event.wait(0.25):
            with self._lock:
                if not self._running:
                    break
                try:
                    if self._mode == 'windows_live' and time.monotonic() - self._collector_heartbeat > 20:
                        self._fail_locked('Agente Windows non disponibile. Verifica l’agente Windows registrato all’accesso e riprova.')
                        break
                    self._handle_closed_locked(self._service.tick(self._now_locked()))
                except Exception as exc:
                    self._fail_locked(exc)
                    break

    def _tail_loop(self, path, offset):
        # Append-only single writer, no rotation during a session. Fail explicitly
        # if the file is replaced or truncated instead of mixing partial records.
        identity = None
        while not self._stop_event.is_set():
            try:
                if self._zeek_proc is not None:
                    if self._zeek_proc.poll() is not None:
                        raise RuntimeError(f'Zeek terminato (codice {self._zeek_proc.returncode}). Controlla interfaccia e permessi.')
                    if sum(p.stat().st_size for p in self._temp_dir.glob('*.log') if p.is_file()) > MAX_LIVE_LOG_BYTES:
                        raise RuntimeError('Limite spazio log live raggiunto: arresta e riavvia la sessione.')
                if path.exists():
                    if not path.is_file():
                        raise RuntimeError('Lo spool deve essere un file regolare.')
                    if self._mode == 'spool_tail' and path.resolve() != path:
                        raise RuntimeError('Percorso spool modificato durante la sessione.')
                    with path.open('rb') as f:
                        import os
                        stat = os.fstat(f.fileno())
                        current = (stat.st_dev, stat.st_ino)
                        if (identity is not None and current != identity) or stat.st_size < offset:
                            raise RuntimeError('Spool ruotato o troncato; riavvia la sessione.')
                        identity = current
                        f.seek(offset)
                        chunk = f.read(MAX_CHUNK_BYTES)
                        offset = f.tell()
                    if chunk:
                        with self._lock:
                            if not self._running or self._stop_event.is_set():
                                break
                            self._ingest_locked(chunk)
                        continue
                elif identity is not None or offset:
                    raise RuntimeError('Spool rimosso durante la sessione.')
            except Exception as exc:
                with self._lock:
                    self._fail_locked(exc)
                break
            self._stop_event.wait(0.1)

    def stop_session(self, flush=True):
        with self._lifecycle:
            return self._stop_impl(flush)

    def _stop_impl(self, flush):
        self._stop_event.set()
        with self._lock:
            proc, threads, temp_dir = self._zeek_proc, list(self._threads), self._temp_dir
            # Prevent new pushes while stopping. Keep service available for flush.
            was_running = self._running
            self._running = False
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
            else:
                proc.wait()
        for thread in threads:
            thread.join()  # workers use bounded local reads and never take lifecycle lock
        with self._lock:
            if self._service is not None and was_running:
                try:
                    now = self._now_locked()
                    self._handle_closed_locked(self._service.finish_input(now, on_event=self._record_recent_locked))
                    if flush and self._service.windows.buffered_events:
                        deadline = now + 62 + self._service.windows.allowed_lateness
                        self._handle_closed_locked(self._service.tick(deadline), forced_at=now)
                except Exception as exc:
                    self._fail_locked(exc)
            self._zeek_proc = self._temp_dir = None
            self._threads = []
            if self._started_at is not None and self._stopped_at is None:
                self._stopped_at = time.time()
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
        return self.get_status()

    def get_status(self, events_page=None, events_until=None, events_session=None):
        with self._lock:
            stats = self._service.statistics() if self._service is not None else dict.fromkeys(
                ('valid_events','invalid_rows','accepted','late','future','processed_events','closed_windows',
                 'hybrid_events','buffered_events','peak_buffered_events','open_windows'), 0)
            stats = dict(stats)
            stats.setdefault('failed', False)
            # Unprocessed accepted events are visible after stop without flush.
            stats['pending_unprocessed_on_stop'] = stats['buffered_events'] if not self._running else 0
            result = {'session_id': self._session_id, 'running': self._running, 'mode': self._mode,
                    'source_label': self._source_label, 'local_subnets': list(self._local_subnets),
                    'collector': dict(self._collector), 'capture_interface': self._capture_interface,
                    'capture_scope': self._capture_scope,
                    'agent_available': self._interfaces_fresh_locked() or (self._running and self._mode == 'windows_live' and time.monotonic()-self._collector_heartbeat < 20),
                    'capture_interfaces': list(self._interfaces) if self._interfaces_fresh_locked() else [],
                    'started_at': self._started_at, 'stopped_at': self._stopped_at,
                    'error': self._error, 'statistics': stats,
                    'closed_windows': list(self._closed_windows), 'alerts': list(self._alerts)}
            if events_page is None:
                # Legacy status clients and collectors only need a bounded preview.
                result['recent_events'] = list(self._recent_events)
            elif self._events is not None:
                if events_session is not None and events_session != self._session_id:
                    events_page, events_until = 1, None
                result['event_page'] = self._events.page(events_page, events_until)
            return result
