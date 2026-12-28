"""API principale di Log Analyzer: analisi batch/real-time multi-host e persistenza su PostgreSQL."""
import asyncio
import hashlib
import ipaddress
import json
import os
import sys
import tempfile
import types
from pathlib import Path

import psycopg
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field

# Compatibilità import per eseguire sia dentro Docker (/app) sia dalla root del repo
import app as _app_pkg

if "backend" not in sys.modules:
    _backend_pkg = types.ModuleType("backend")
    _backend_pkg.__path__ = [str(Path(__file__).resolve().parents[1])]
    _backend_pkg.app = _app_pkg
    sys.modules["backend"] = _backend_pkg
    sys.modules["backend.app"] = _app_pkg

from app.analysis.analysis_service import analyze_network_log
from app.analysis.parsers.connection_parser import parse_connection_log
from app.pcap_converter import (
    ZeekUnavailableError,
    convert_pcap_to_zeek_jsonl,
    is_pcap_filename,
)
from app.input_adapter import select_log_input
from app.realtime_manager import RealtimeSessionManager, MAX_CHUNK_BYTES

app = FastAPI(title="Log Analyzer API", version="1.0.0")

# Nel container Docker corrisponde a /app/models; in locale a backend/models
MODEL_DIR = Path(__file__).resolve().parents[1] / "models"

# Limite massimo dimensione file caricato (default 150 MB per supportare PCAP/PCAPNG)
MAX_UPLOAD_SIZE_MB = int(os.environ.get("MAX_UPLOAD_SIZE_MB", "150"))
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024

# Limite massimo di conversioni/analisi concorrenti per proteggere CPU e RAM
MAX_CONCURRENT_ANALYSES = int(os.environ.get("MAX_CONCURRENT_ANALYSES", "2"))
_ANALYSIS_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_ANALYSES)

RULE_LABELS = {
    "possible_port_scan": "Possibile Port Scan",
    "high_connection_volume": "Volume di connessioni elevato",
    "BR-001": "Possibile Port Scan",
    "BR-002": "Volume di connessioni elevato",
    "BR-004": "Anomalia comportamentale estesa",
}


class RealtimeSelection(BaseModel):
    session_id: str
    through: int = Field(ge=0)
    excluded_through: int = Field(ge=0)
    toggled: set[int] = Field(default_factory=set)


class SaveLogsPayload(BaseModel):
    realtime: RealtimeSelection | None = None
    logs: list[dict]
    alerts: list[dict] = []


def _get_db_connection():
    return psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=3)


def _ensure_tables(conn):
    """Crea le tabelle se assenti ed esegue in sicurezza le migrazioni incrementali."""
    with conn.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS saved_logs (
                id SERIAL PRIMARY KEY,
                log_key TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                source_type TEXT,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER,
                protocol TEXT,
                duration DOUBLE PRECISION,
                bytes_sent BIGINT,
                bytes_received BIGINT,
                connection_state TEXT,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS saved_alerts (
                id SERIAL PRIMARY KEY,
                alert_key TEXT UNIQUE NOT NULL,
                tipo TEXT NOT NULL,
                detection_method TEXT,
                finestra TEXT NOT NULL,
                ip TEXT,
                anomaly_score DOUBLE PRECISION,
                motivo TEXT NOT NULL,
                details JSONB,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )
            """
        )
        cur.execute(
            """
            ALTER TABLE saved_alerts
            ADD COLUMN IF NOT EXISTS details JSONB
            """
        )
    conn.commit()


def _parse_and_validate_subnets(raw_subnets: str) -> list[str]:
    """Converte la stringa multipart delle subnet in lista CIDR validata."""
    if not raw_subnets or not raw_subnets.strip():
        raise HTTPException(
            status_code=422,
            detail="Specifica almeno una subnet locale in formato CIDR (es. 192.168.1.0/24).",
        )

    tokens = [
        token.strip()
        for token in raw_subnets.replace(";", ",").split(",")
        if token.strip()
    ]
    if not tokens:
        raise HTTPException(
            status_code=422,
            detail="Specifica almeno una subnet locale valida (es. 192.168.1.0/24).",
        )

    validated: list[str] = []
    for token in tokens:
        if "/" not in token:
            raise HTTPException(
                status_code=422,
                detail=f"Subnet non valida '{token}': indica il prefisso CIDR (es. {token}/24).",
            )
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail=f"Subnet non valida '{token}'. Usa un indirizzo di rete CIDR (es. 192.168.1.0/24).",
            )
        normalized = str(network)
        if normalized not in validated:
            validated.append(normalized)

    return validated


def _format_hybrid_events(
    hybrid_events: list[dict],
    dataset_sha256: str = "",
) -> list[dict]:
    """Adatta gli eventi ibridi mantenendo i campi legacy della UI e la provenienza."""
    formatted = []

    for event in hybrid_events:
        scope = event.get("analysis_scope") or "host"
        host_ip = event.get("host_ip")
        direction = event.get("traffic_direction") or "both"
        window_start = event.get("window_start") or ""
        window_end = event.get("window_end") or ""
        priority = (event.get("priority") or "low").lower()
        detected_by_both = bool(event.get("detected_by_both", False))
        detection_methods = list(event.get("detection_methods") or [])
        rule_ids = list(event.get("rule_ids") or [])
        evidence = list(event.get("evidence") or [])

        model_versions = sorted(
            {
                str(item.get("model_version"))
                for item in evidence
                if item.get("model_version")
            }
        )

        raw_score = event.get("max_anomaly_score")
        anomaly_score = round(float(raw_score), 4) if raw_score is not None else None

        rule_titles = [
            f"{RULE_LABELS.get(rid, rid)} ({rid})" for rid in rule_ids
        ]

        if detected_by_both:
            if rule_titles:
                tipo = f"Evento ibrido: {', '.join(rule_titles)} + Anomalia statistica ML"
            else:
                tipo = "Evento ibrido: Regole comportamentali + Isolation Forest"
            detection_method = "Ibrido (Regole comportamentali + Isolation Forest)"
        elif "behavioral_rule" in detection_methods:
            tipo = ", ".join(rule_titles) if rule_titles else "Anomalia comportamentale"
            detection_method = "Regole comportamentali"
        elif "isolation_forest" in detection_methods:
            tipo = "Anomalia statistica (Isolation Forest)"
            detection_method = "Isolation Forest (ML)"
        else:
            tipo = "Evento di sicurezza rilevato"
            detection_method = ", ".join(detection_methods) or "Motore di analisi"

        ip_label = "Intera rete osservata" if scope == "network" else (host_ip or "Host locale")
        finestra = f"{window_start} → {window_end}"

        reasons = []
        for item in evidence:
            reason_text = item.get("reason")
            if reason_text and reason_text not in reasons:
                reasons.append(reason_text)
        motivo = "\n".join(reasons) if reasons else "Anomalia rilevata nella finestra temporale."

        # Chiave deterministica: indipendente dal nome file, ma distingue dataset/sessioni e versioni ML
        raw_key = (
            f"{dataset_sha256}|{scope}|{host_ip or 'network'}|{direction}|"
            f"{window_start}|{window_end}|{','.join(sorted(rule_ids))}|"
            f"{','.join(sorted(detection_methods))}|{','.join(model_versions)}"
        )
        digest = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:12]
        alert_id = f"hyb-{scope}-{digest}"

        formatted.append(
            {
                # Campi legacy richiesti dalla UI
                "id": alert_id,
                "tipo": tipo,
                "detection_method": detection_method,
                "finestra": finestra,
                "ip": ip_label,
                "anomaly_score": anomaly_score,
                "motivo": motivo,
                # Campi estesi Hybrid Detection e provenienza
                "type": event.get("type", "hybrid_event"),
                "priority": priority,
                "analysis_scope": scope,
                "host_ip": host_ip,
                "traffic_direction": direction,
                "window_start": window_start,
                "window_end": window_end,
                "detected_by_both": detected_by_both,
                "rule_ids": rule_ids,
                "detection_methods": detection_methods,
                "model_versions": model_versions,
                "dataset_sha256": dataset_sha256,
                "alert_count": int(event.get("alert_count", len(evidence))),
                "max_anomaly_score": anomaly_score,
                "evidence": evidence,
            }
        )

    return formatted


_REALTIME_MANAGER = RealtimeSessionManager(
    model_dir=MODEL_DIR,
    formatter=_format_hybrid_events,
)


def _run_conversion_and_analysis(
    input_path: Path,
    filename: str,
    parsed_subnets: list[str],
    converted_log_path: Path | None,
) -> tuple[dict, list[dict]]:
    """Esegue in thread separato l'eventuale conversione Zeek e la pipeline di analisi."""
    adapter = select_log_input(filename, converted_log_path, convert_pcap_to_zeek_jsonl)
    analysis_input_path = adapter.prepare(input_path)

    analysis = analyze_network_log(
        file_path=analysis_input_path,
        local_subnets=parsed_subnets,
        model_dir=MODEL_DIR,
    )

    raw_events = analysis.get("logs")
    if raw_events is None:
        raw_events, _ = parse_connection_log(analysis_input_path)

    return analysis, raw_events


@app.on_event("startup")
def init_db_on_startup():
    """Tenta l'inizializzazione schema all'avvio del container senza bloccare il boot."""
    try:
        with _get_db_connection() as conn:
            _ensure_tables(conn)
    except Exception:
        pass


@app.get("/api/health")
def health():
    """Controlla la connessione al database e verifica le tabelle."""
    try:
        with _get_db_connection() as connection:
            _ensure_tables(connection)
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()
    except (psycopg.Error, KeyError):
        raise HTTPException(status_code=503, detail="Database non disponibile")
    return {"status": "ok", "database": "connected"}


@app.get("/api/info")
def info():
    return {
        "project": "Log Analyzer",
        "version": "1.0.0",
        "scope": "multi-host and network-level traffic analysis",
        "detection_engine": "hybrid (behavioral rules + dual isolation forest models)",
        "supported_formats": [".log", ".json", ".pcap", ".pcapng"],
        "max_upload_mb": MAX_UPLOAD_SIZE_MB,
        "realtime_modes": ["zeek_live", "spool_tail", "http_push", "windows_live"],
    }


@app.post("/api/analyze")
async def analyze_log_file(
    file: UploadFile = File(...),
    local_subnets: str = Form(""),
):
    """Riceve un file Zeek JSON Lines o PCAP/PCAPNG e le subnet locali, eseguendo l'analisi."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="Nessun file ricevuto")

    parsed_subnets = _parse_and_validate_subnets(local_subnets)

    # Stream to disk and hash incrementally, avoiding two full in-memory copies.
    tmp_path = None
    converted_log_path = None
    total_bytes = 0
    digest = hashlib.sha256()
    is_pcap = is_pcap_filename(file.filename)
    try:
        suffix = Path(file.filename).suffix.lower() or '.log'
        with tempfile.NamedTemporaryFile(mode='wb', delete=False, suffix=suffix) as tmp:
            tmp_path = Path(tmp.name)
            while chunk := await file.read(1024 * 1024):
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_SIZE_BYTES:
                    raise HTTPException(status_code=413, detail=f"File troppo grande: supera il limite massimo consentito di {MAX_UPLOAD_SIZE_MB} MB.")
                digest.update(chunk)
                tmp.write(chunk)
        if not total_bytes:
            raise HTTPException(status_code=400, detail='Il file caricato è vuoto')
        dataset_sha256 = digest.hexdigest()[:16]

        if is_pcap:
            with tempfile.NamedTemporaryFile(
                mode="wb", delete=False, suffix=".conn.log"
            ) as converted_tmp:
                converted_log_path = Path(converted_tmp.name)

        async with _ANALYSIS_SEMAPHORE:
            analysis, raw_events = await asyncio.to_thread(
                _run_conversion_and_analysis,
                tmp_path,
                file.filename,
                parsed_subnets,
                converted_log_path,
            )

        # ID deterministici basati sul contenuto (indipendenti dal nome file)
        seen_counts: dict[str, int] = {}
        logs_with_id = []
        for ev in raw_events:
            row = dict(ev)
            conn_state = ev.get("conn_state") or ev.get("connection_state")
            row["conn_state"] = conn_state
            row["connection_state"] = conn_state

            fingerprint = (
                f"{ev.get('uid') or ''}|{ev.get('timestamp')}|"
                f"{ev.get('src_ip')}|{ev.get('src_port')}|"
                f"{ev.get('dst_ip')}|{ev.get('dst_port')}|"
                f"{ev.get('protocol')}|{ev.get('duration')}|"
                f"{ev.get('bytes_sent')}|{ev.get('bytes_received')}|{conn_state or ''}"
            )
            occ = seen_counts.get(fingerprint, 0) + 1
            seen_counts[fingerprint] = occ
            digest = hashlib.sha1(f"{fingerprint}|#{occ}".encode("utf-8")).hexdigest()[:16]
            row["id"] = f"log-{digest}"
            logs_with_id.append(row)

        formatted_alerts = _format_hybrid_events(
            analysis.get("alerts", []),
            dataset_sha256=dataset_sha256,
        )

        service_summary = analysis.get("summary", {})
        ml_stats = analysis.get("ml_statistics", {})

        summary = {
            # Campi legacy letti dalla UI
            "valid_events": service_summary.get("valid_events", len(logs_with_id)),
            "discarded_rows": service_summary.get("invalid_rows", 0),
            "time_windows": service_summary.get("network_windows", 0),
            "ml_status": "attivo (host-outbound + network)",
            "sources_detected": ["connection"],
            # Nuove metriche multi-host / hybrid e provenienza
            "dataset_sha256": dataset_sha256,
            "input_format": "pcap" if is_pcap else "zeek_jsonl",
            "network_windows": service_summary.get("network_windows", 0),
            "host_windows": service_summary.get("host_windows", 0),
            "host_outbound_windows": service_summary.get("host_outbound_windows", 0),
            "ml_alerts": service_summary.get("ml_alerts", 0),
            "behavioral_alerts": service_summary.get("behavioral_alerts", 0),
            "hybrid_events": service_summary.get("hybrid_events", len(formatted_alerts)),
            "correlated_alert_references": service_summary.get(
                "correlated_alert_references", 0
            ),
            "ml_statistics": ml_stats,
            "local_subnets": parsed_subnets,
        }

        return {
            "filename": file.filename,
            "logs": logs_with_id,
            "alerts": formatted_alerts,
            "summary": summary,
        }
    except ZeekUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except FileNotFoundError:
        raise HTTPException(
            status_code=503,
            detail="Modello Isolation Forest richiesto non disponibile nel servizio.",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Errore interno durante l'elaborazione del file di log.",
        )
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        if converted_log_path and converted_log_path.exists():
            converted_log_path.unlink(missing_ok=True)


@app.get("/api/logs")
def get_saved_history():
    """Restituisce i log selezionati e gli eventi ibridi completi salvati su PostgreSQL."""
    try:
        with _get_db_connection() as conn:
            _ensure_tables(conn)
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT log_key, timestamp, source_type, src_ip, dst_ip, dst_port,
                           protocol, duration, bytes_sent, bytes_received, connection_state
                    FROM saved_logs
                    ORDER BY id DESC
                    """
                )
                logs = [
                    {
                        "id": row[0],
                        "timestamp": row[1],
                        "source_type": row[2],
                        "src_ip": row[3],
                        "dst_ip": row[4],
                        "dst_port": row[5],
                        "protocol": row[6],
                        "duration": row[7],
                        "bytes_sent": row[8],
                        "bytes_received": row[9],
                        "conn_state": row[10],
                        "connection_state": row[10],
                    }
                    for row in cur.fetchall()
                ]

                cur.execute(
                    """
                    SELECT alert_key, tipo, detection_method, finestra, ip, anomaly_score, motivo, details
                    FROM saved_alerts
                    ORDER BY id DESC
                    """
                )
                alerts = []
                for row in cur.fetchall():
                    base_alert = {
                        "id": row[0],
                        "tipo": row[1],
                        "detection_method": row[2],
                        "finestra": row[3],
                        "ip": row[4],
                        "anomaly_score": row[5],
                        "motivo": row[6],
                    }
                    raw_details = row[7]
                    if isinstance(raw_details, str):
                        try:
                            raw_details = json.loads(raw_details)
                        except json.JSONDecodeError:
                            raw_details = None

                    if isinstance(raw_details, dict):
                        merged = {**raw_details, **base_alert}
                        merged["evidence"] = raw_details.get("evidence", [])
                        alerts.append(merged)
                    else:
                        base_alert["evidence"] = []
                        alerts.append(base_alert)

        return {"logs": logs, "alerts": alerts}
    except (psycopg.Error, KeyError):
        raise HTTPException(status_code=503, detail="Database non disponibile durante la lettura dello storico.")


@app.post("/api/logs")
def save_selected_logs(payload: SaveLogsPayload):
    """Salva su PostgreSQL i log selezionati e gli eventi ibridi con i dettagli JSONB."""
    logs = payload.logs
    if payload.realtime is not None:
        if logs:
            raise HTTPException(status_code=422, detail="Invia i log oppure la selezione real-time.")
        logs = _REALTIME_MANAGER.selected_events(**payload.realtime.model_dump())
    try:
        inserted_logs = 0
        with _get_db_connection() as conn:
            _ensure_tables(conn)
            try:
                with conn.cursor() as cur:
                    for item in logs:
                        log_key = str(
                            item.get("id")
                            or f"{item.get('timestamp')}-{item.get('src_ip')}-{item.get('dst_ip')}-{item.get('dst_port')}"
                        )
                        conn_state = item.get("connection_state") or item.get("conn_state")
                        cur.execute(
                            """
                            INSERT INTO saved_logs (
                                log_key, timestamp, source_type, src_ip, dst_ip, dst_port,
                                protocol, duration, bytes_sent, bytes_received, connection_state
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (log_key) DO NOTHING
                            """,
                            (
                                log_key,
                                item.get("timestamp"),
                                item.get("source_type", "connection"),
                                item.get("src_ip"),
                                item.get("dst_ip"),
                                item.get("dst_port"),
                                item.get("protocol"),
                                item.get("duration"),
                                item.get("bytes_sent"),
                                item.get("bytes_received"),
                                conn_state,
                            ),
                        )
                        inserted_logs += cur.rowcount

                    for alert in payload.alerts:
                        alert_key = str(
                            alert.get("id")
                            or f"{alert.get('tipo')}-{alert.get('finestra')}-{alert.get('ip')}"
                        )
                        details_json = json.dumps(alert)
                        cur.execute(
                            """
                            INSERT INTO saved_alerts (
                                alert_key, tipo, detection_method, finestra, ip, anomaly_score, motivo, details
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                            ON CONFLICT (alert_key) DO UPDATE
                            SET details = COALESCE(saved_alerts.details, EXCLUDED.details)
                            """,
                            (
                                alert_key,
                                alert.get("tipo"),
                                alert.get("detection_method"),
                                alert.get("finestra"),
                                alert.get("ip"),
                                alert.get("anomaly_score"),
                                alert.get("motivo"),
                                details_json,
                            ),
                        )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

        history = get_saved_history()
        return {
            "inserted_logs": inserted_logs,
            "logs": history["logs"],
            "alerts": history["alerts"],
        }
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (psycopg.Error, KeyError):
        raise HTTPException(status_code=503, detail="Database non disponibile durante il salvataggio.")


@app.on_event("shutdown")
def shutdown_realtime():
    _REALTIME_MANAGER.close()


@app.get("/api/realtime/status")
def get_realtime_status(
    events_page: int | None = Query(None, ge=1),
    events_until: int | None = Query(None, ge=1),
    events_session: str | None = None,
):
    """Stato e pagina opzionale delle connessioni, letti dalla stessa sessione."""
    return _REALTIME_MANAGER.get_status(events_page, events_until, events_session)


@app.post("/api/realtime/start")
async def start_realtime_monitoring(
    request: Request,
    mode: str = Form("http_push"),
    local_subnets: str = Form(""),
    interface: str = Form("eth0"),
    spool_path: str = Form(""),
    enable_br004: bool = Form(False),
    capture_scope: str = Form("host"),
    network_authorized: bool = Form(False),
):
    """Avvia una sessione di monitoraggio real-time con una sola sorgente."""
    # Browser cross-origin HTML forms cannot supply this non-simple header.
    # No CORS is enabled: prevent a foreign page from starting physical capture.
    if mode == "windows_live" and request.headers.get("X-Local-Capture") != "1":
        raise HTTPException(status_code=403, detail="Avvia la cattura Windows dalla dashboard locale.")
    parsed_subnets = _parse_and_validate_subnets(local_subnets)

    try:
        return await asyncio.to_thread(
            _REALTIME_MANAGER.start_session,
            mode=mode,
            local_subnets=parsed_subnets,
            interface=interface,
            spool_path=spool_path.strip() or None,
            enable_br004=enable_br004,
            capture_scope=capture_scope,
            network_authorized=network_authorized,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


class CaptureInterface(BaseModel):
    number: int
    device: str
    name: str
    host_ip: str | None = None


@app.post("/api/realtime/interfaces")
def update_capture_interfaces(payload: list[CaptureInterface], request: Request):
    if request.headers.get("X-Local-Collector") != "1":
        raise HTTPException(status_code=403, detail="Inventario riservato al collector locale.")
    try:
        return _REALTIME_MANAGER.update_interfaces([row.model_dump() for row in payload])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


class CollectorReport(BaseModel):
    state: str
    captured_bytes: int = 0
    zeek_records: int = 0
    message: str = ""


@app.get("/api/realtime/collector")
def get_collector_command():
    return _REALTIME_MANAGER.collector_command()


@app.post("/api/realtime/collector")
def report_collector(payload: CollectorReport, request: Request):
    if payload.captured_bytes < 0 or payload.zeek_records < 0 or len(payload.message) > 500:
        raise HTTPException(status_code=422, detail="Report collector non valido.")
    try:
        return _REALTIME_MANAGER.collector_report(
            request.headers.get("X-Realtime-Session"), payload.model_dump())
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post("/api/realtime/ingest")
async def ingest_realtime_chunk(request: Request):
    """One bounded JSONL batch, bound to the active HTTP collector session."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_CHUNK_BYTES:
            raise HTTPException(status_code=413, detail="Payload real-time troppo grande (max 1 MiB).")
        body.extend(chunk)
    try:
        return await asyncio.to_thread(_REALTIME_MANAGER.ingest_bytes, bytes(body),
                                       request.headers.get("X-Realtime-Session"))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Errore del motore real-time; controlla lo stato.")


@app.post("/api/realtime/stop")
async def stop_realtime_monitoring(flush: bool = True):
    """Arresta la sessione real-time attiva e chiude eventuali finestre pendenti."""
    return await asyncio.to_thread(_REALTIME_MANAGER.stop_session, flush)

@app.delete("/api/logs")
def clear_saved_history():
    """Elimina tutti i log e gli alert salvati nello storico su PostgreSQL."""
    try:
        with _get_db_connection() as conn:
            _ensure_tables(conn)
            try:
                with conn.cursor() as cur:
                    cur.execute("TRUNCATE TABLE saved_logs, saved_alerts RESTART IDENTITY")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        return {"logs": [], "alerts": []}
    except (psycopg.Error, KeyError):
        raise HTTPException(
            status_code=503,
            detail="Database non disponibile durante l'eliminazione dello storico.",
        )