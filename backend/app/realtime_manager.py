"""Gestore thread-safe delle sessioni di monitoraggio real-time."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from app.analysis.parsers.connection_parser import normalize_connection
from app.analysis.realtime.realtime_service import RealtimeService

DEFAULT_SPOOL_FILE = Path("/realtime_spool/conn.log")
MAX_STORED_ALERTS = 500
MAX_STORED_WINDOWS = 120
MAX_RECENT_EVENTS = 100


class RealtimeSessionManager:
    """Gestisce una sessione real-time singola con tick periodico e sorgenti live."""

    def __init__(
        self,
        model_dir: Path,
        formatter: Callable[[list[dict], str], list[dict]],
    ) -> None:
        self._model_dir = Path(model_dir)
        self._formatter = formatter
        self._lock = threading.Lock()

        self._service: RealtimeService | None = None
        self._session_id: str = ""
        self._mode: str = "idle"
        self._source_label: str = ""
        self._local_subnets: list[str] = []
        self._running: bool = False
        self._started_at: float | None = None
        self._stopped_at: float | None = None
        self._last_clock: float = 0.0
        self._error: str | None = None

        self._alerts: list[dict] = []
        self._seen_alert_ids: set[str] = set()
        self._closed_windows: deque[dict] = deque(maxlen=MAX_STORED_WINDOWS)
        self._recent_events: deque[dict] = deque(maxlen=MAX_RECENT_EVENTS)

        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._zeek_proc: subprocess.Popen | None = None
        self._temp_dir: Path | None = None

    def _now_locked(self) -> float:
        now = time.time()
        if now < self._last_clock:
            now = self._last_clock
        self._last_clock = now
        return now

    def _record_recent_events_locked(self, chunk: bytes) -> None:
        for raw_line in chunk.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(b"#"):
                continue
            try:
                parsed = json.loads(line.decode("utf-8"))
                normalized = normalize_connection(parsed)
                digest = hashlib.sha1(raw_line).hexdigest()[:12]
                normalized["id"] = f"rt-log-{digest}"
                self._recent_events.appendleft(normalized)
            except Exception:
                continue

    def _handle_closed_windows_locked(self, closed: list[dict]) -> None:
        for win in closed:
            formatted_alerts = self._formatter(
                win.get("alerts", []),
                self._session_id,
            )
            for alert in formatted_alerts:
                aid = alert.get("id")
                if aid and aid not in self._seen_alert_ids:
                    self._seen_alert_ids.add(aid)
                    self._alerts.insert(0, alert)
                    if len(self._alerts) > MAX_STORED_ALERTS:
                        removed = self._alerts.pop()
                        if removed.get("id"):
                            self._seen_alert_ids.discard(removed["id"])

            self._closed_windows.appendleft(
                {
                    "window_start_epoch": win["window_start_epoch"],
                    "window_end_epoch": win["window_end_epoch"],
                    "event_count": win["event_count"],
                    "network_windows": win["network_windows"],
                    "host_windows": win["host_windows"],
                    "behavioral_alerts": win["behavioral_alerts"],
                    "hybrid_alerts": len(formatted_alerts),
                    "ml_statistics": win["ml_statistics"],
                }
            )

    def start_session(
        self,
        *,
        mode: str,
        local_subnets: list[str],
        interface: str = "eth0",
        spool_path: str | None = None,
        enable_br004: bool = False,
        allowed_lateness: float = 1.0,
    ) -> dict:
        if mode not in {"zeek_live", "spool_tail"}:
            raise ValueError(
                "Modalità real-time non valida. Usa: zeek_live oppure spool_tail."
            )

        # Ferma eventuale sessione precedente prima di avviarne una nuova
        self.stop_session(flush=False)

        service = RealtimeService(
            local_subnets=local_subnets,
            model_dir=self._model_dir,
            enable_br004=enable_br004,
            allowed_lateness=allowed_lateness,
        )

        with self._lock:
            self._service = service
            self._session_id = hashlib.sha256(
                f"{time.time_ns()}|{mode}|{','.join(local_subnets)}".encode("utf-8")
            ).hexdigest()[:12]
            self._mode = mode
            self._local_subnets = list(local_subnets)
            self._running = True
            self._started_at = time.time()
            self._stopped_at = None
            self._last_clock = self._started_at
            self._error = None
            self._alerts = []
            self._seen_alert_ids = set()
            self._closed_windows.clear()
            self._recent_events.clear()
            self._stop_event = threading.Event()
            self._threads = []
            self._zeek_proc = None
            self._temp_dir = None

            # Inizializza l'orologio interno di WindowManager
            service.tick(self._now_locked())

            ticker = threading.Thread(
                target=self._ticker_loop,
                name="rt-ticker",
                daemon=True,
            )
            self._threads.append(ticker)
            ticker.start()

            if mode == "zeek_live":
                iface = (interface or "eth0").strip() or "eth0"
                self._source_label = f"Cattura live Zeek su interfaccia '{iface}'"
                worker = threading.Thread(
                    target=self._zeek_live_loop,
                    args=(iface,),
                    name="rt-zeek-live",
                    daemon=True,
                )
                self._threads.append(worker)
                worker.start()
            elif mode == "spool_tail":
                target_path = Path(spool_path).expanduser() if spool_path else DEFAULT_SPOOL_FILE
                self._source_label = f"Collector / Tailing '{target_path}' + HTTP push (/api/realtime/ingest)"
                worker = threading.Thread(
                    target=self._tail_file_loop,
                    args=(target_path, True),
                    name="rt-spool-tail",
                    daemon=True,
                )
                self._threads.append(worker)
                worker.start()

        return self.get_status()

    def ingest_bytes(self, chunk: bytes) -> dict:
        if not chunk:
            return self.get_status()

        with self._lock:
            if self._service is None or not self._running:
                raise RuntimeError("Nessuna sessione real-time attiva.")
            now = self._now_locked()
            try:
                closed = self._service.ingest(chunk, now)
                self._record_recent_events_locked(chunk)
                self._handle_closed_windows_locked(closed)
            except Exception as exc:
                self._error = str(exc)
                self._running = False
                self._stop_event.set()
                raise

        return self.get_status()

    def _ticker_loop(self) -> None:
        while not self._stop_event.wait(0.5):
            with self._lock:
                if self._service is None or not self._running:
                    break
                now = self._now_locked()
                try:
                    closed = self._service.tick(now)
                    self._handle_closed_windows_locked(closed)
                except Exception as exc:
                    self._error = str(exc)
                    self._running = False
                    self._stop_event.set()
                    break

    def _zeek_live_loop(self, interface: str) -> None:
        zeek_bin = shutil.which("zeek") or ("/opt/zeek/bin/zeek" if Path("/opt/zeek/bin/zeek").exists() else None)
        if not zeek_bin:
            with self._lock:
                self._error = "Eseguibile Zeek non trovato nel container backend."
                self._running = False
                self._stop_event.set()
            return

        work_dir = Path(tempfile.mkdtemp(prefix="zeek_live_"))
        with self._lock:
            self._temp_dir = work_dir

        conn_log = work_dir / "conn.log"
        cmd = [zeek_bin, "-C", "-i", interface, "LogAscii::use_json=T"]

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(work_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            with self._lock:
                self._zeek_proc = proc

            time.sleep(0.6)
            if proc.poll() is not None and proc.returncode != 0:
                stderr_out = (proc.stderr.read() if proc.stderr else "").strip()
                with self._lock:
                    self._error = (
                        f"Zeek non è riuscito ad avviare la cattura su '{interface}': "
                        f"{stderr_out or f'exit code {proc.returncode}'}"
                    )
                    self._running = False
                    self._stop_event.set()
                return

            self._tail_file_loop(conn_log, from_start=True)
        except Exception as exc:
            with self._lock:
                self._error = f"Errore cattura live Zeek: {exc}"
                self._running = False
                self._stop_event.set()

    def _tail_file_loop(self, file_path: Path, from_start: bool = False) -> None:
        offset = 0
        initialized = from_start

        while not self._stop_event.is_set():
            try:
                if file_path.exists():
                    size = file_path.stat().st_size
                    if not initialized:
                        offset = size
                        initialized = True
                    elif size < offset:
                        offset = 0

                    if size > offset:
                        with file_path.open("rb") as fh:
                            fh.seek(offset)
                            chunk = fh.read()
                            offset = fh.tell()

                        if chunk:
                            with self._lock:
                                if self._service is None or not self._running:
                                    break
                                now = self._now_locked()
                                closed = self._service.ingest(chunk, now)
                                self._record_recent_events_locked(chunk)
                                self._handle_closed_windows_locked(closed)
            except Exception as exc:
                with self._lock:
                    self._error = f"Errore lettura flusso real-time: {exc}"
                    self._running = False
                    self._stop_event.set()
                break

            self._stop_event.wait(0.35)

    def stop_session(self, flush: bool = True) -> dict:
        self._stop_event.set()

        with self._lock:
            proc = self._zeek_proc
            self._zeek_proc = None
            threads = list(self._threads)
            self._threads = []
            temp_dir = self._temp_dir
            self._temp_dir = None

        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

        current = threading.current_thread()
        for th in threads:
            if th is not current and th.is_alive():
                th.join(timeout=2.0)

        with self._lock:
            if self._service is not None and self._running:
                try:
                    now = self._now_locked()
                    closed = self._service.finish_input(now)
                    self._handle_closed_windows_locked(closed)

                    if flush and self._service.windows.buffered_events > 0:
                        flush_clock = now + 60.0 + self._service.windows.allowed_lateness + 0.1
                        self._last_clock = flush_clock
                        closed_final = self._service.tick(flush_clock)
                        self._handle_closed_windows_locked(closed_final)
                except Exception as exc:
                    self._error = str(exc)

            self._running = False
            if self._stopped_at is None and self._started_at is not None:
                self._stopped_at = time.time()

        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)

        return self.get_status()

    def get_status(self) -> dict:
        with self._lock:
            stats = (
                self._service.statistics()
                if self._service is not None
                else {
                    "valid_events": 0,
                    "invalid_rows": 0,
                    "accepted": 0,
                    "late": 0,
                    "future": 0,
                    "processed_events": 0,
                    "closed_windows": 0,
                    "hybrid_events": 0,
                    "buffered_events": 0,
                    "peak_buffered_events": 0,
                    "open_windows": 0,
                    "failed": False,
                }
            )
            return {
                "session_id": self._session_id,
                "running": self._running,
                "mode": self._mode,
                "source_label": self._source_label,
                "local_subnets": list(self._local_subnets),
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "error": self._error,
                "statistics": stats,
                "closed_windows": list(self._closed_windows),
                "alerts": list(self._alerts),
                "recent_events": list(self._recent_events),
            }