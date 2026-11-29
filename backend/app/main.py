"""API principale di Log Analyzer: analisi batch e persistenza selettiva su PostgreSQL."""
import json
import os
import sys
import tempfile
import types
from pathlib import Path

import psycopg
from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel

# Compatibilità import per eseguire sia dentro Docker (/app) sia dalla root del repo
import app as _app_pkg

if "backend" not in sys.modules:
    _backend_pkg = types.ModuleType("backend")
    _backend_pkg.app = _app_pkg
    sys.modules["backend"] = _backend_pkg
    sys.modules["backend.app"] = _app_pkg

from app.analysis.detection.behavioral import detect_behavioral_anomalies
from app.analysis.detection.isolation_forest import (
    detect_ml_anomalies,
    load_model,
)
from app.analysis.features.connection_features import extract_connection_features
from app.analysis.parsers.connection_parser import parse_connection_log

app = FastAPI(title="Log Analyzer API", version="0.2.0")

# Percorso del modello Isolation Forest (funziona sia in Docker sia in locale)
_CANDIDATE_MODEL_PATHS = [
    Path(__file__).resolve().parents[1] / "models" / "isolation_forest.joblib",
    Path("backend/models/isolation_forest.joblib"),
]
MODEL_PATH = next(
    (p for p in _CANDIDATE_MODEL_PATHS if p.exists()),
    _CANDIDATE_MODEL_PATHS[0],
)

RULE_LABELS = {
    "possible_port_scan": "Possibile Port Scan",
    "high_connection_volume": "Volume di connessioni elevato",
}


class SaveLogsPayload(BaseModel):
    logs: list[dict]
    alerts: list[dict] = []


def _get_db_connection():
    return psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=3)


def _ensure_tables(conn):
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
                created_at TIMESTAMPTZ DEFAULT NOW()
            )
            """
        )
    conn.commit()


def _format_alerts(behavioral_alerts, ml_alerts):
    formatted = []

    for idx, alert in enumerate(behavioral_alerts, start=1):
        tipo_base = RULE_LABELS.get(alert.get("type"), alert.get("type", "Regola comportamentale"))
        rule_id = alert.get("rule_id", f"BR-{idx}")
        finestra = f"{alert['window_start']} → {alert['window_end']}"
        ip = alert.get("target_ip") or "Multipli (intera finestra)"

        formatted.append(
            {
                "id": f"br-{idx}-{alert['window_start']}",
                "tipo": f"{tipo_base} ({rule_id})",
                "detection_method": "Regole comportamentali",
                "finestra": finestra,
                "ip": ip,
                "anomaly_score": None,
                "motivo": alert["reason"],
            }
        )

    for idx, alert in enumerate(ml_alerts, start=1):
        finestra = f"{alert['window_start']} → {alert['window_end']}"
        formatted.append(
            {
                "id": f"ml-{idx}-{alert['window_start']}",
                "tipo": "Anomalia statistica (Isolation Forest)",
                "detection_method": "Isolation Forest (ML)",
                "finestra": finestra,
                "ip": "Profilo finestra 60s",
                "anomaly_score": round(float(alert["anomaly_score"]), 4),
                "motivo": alert["reason"],
            }
        )

    return formatted


@app.get("/api/health")
def health():
    """Controlla la connessione al database e inizializza le tabelle se assenti."""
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
        "scope": "network events of a single device",
        "detection_engine": "hybrid (behavioral rules + isolation forest)",
    }


@app.post("/api/analyze")
async def analyze_log_file(file: UploadFile = File(...)):
    """Riceve un file conn.log (JSON Lines), esegue parsing, finestre 60s e rilevamento ibrido."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="Nessun file ricevuto")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Il file caricato è vuoto")

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", delete=False, suffix=".log") as tmp:
            tmp.write(raw_bytes)
            tmp_path = Path(tmp.name)

        # 1. Parsing e normalizzazione
        events, parse_errors = parse_connection_log(tmp_path)
        if not events:
            detail = parse_errors[0] if parse_errors else "Nessun record di connessione valido trovato nel file."
            raise HTTPException(status_code=422, detail=detail)

        # Aggiunge un ID univoco per la selezione tramite checkbox nel frontend
        logs_with_id = []
        for idx, ev in enumerate(events, start=1):
            row = dict(ev)
            row["id"] = f"{idx}-{ev['timestamp']}-{ev['src_ip']}-{ev['dst_ip']}-{ev.get('dst_port')}"
            logs_with_id.append(row)

        # 2. Estrazione features su finestre temporali da 60 secondi
        windows = extract_connection_features(events, window_seconds=60)

        # 3. Motore a regole comportamentali
        behavioral_alerts = detect_behavioral_anomalies(windows)

        # 4. Motore Isolation Forest (Machine Learning)
        ml_alerts = []
        ml_status = "attivo"
        try:
            bundle = load_model(MODEL_PATH)
            ml_result = detect_ml_anomalies(windows, bundle)
            ml_alerts = ml_result.get("alerts", [])
        except Exception as exc:
            ml_status = f"non attivo ({exc})"

        all_alerts = _format_alerts(behavioral_alerts, ml_alerts)

        return {
            "filename": file.filename,
            "logs": logs_with_id,
            "alerts": all_alerts,
            "summary": {
                "valid_events": len(logs_with_id),
                "discarded_rows": len(parse_errors),
                "time_windows": len(windows),
                "ml_status": ml_status,
                "sources_detected": ["connection"],
            },
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


@app.get("/api/logs")
def get_saved_history():
    """Restituisce i log selezionati dall'utente e gli avvisi salvati su PostgreSQL."""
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
                        "connection_state": row[10],
                    }
                    for row in cur.fetchall()
                ]

                cur.execute(
                    """
                    SELECT alert_key, tipo, detection_method, finestra, ip, anomaly_score, motivo
                    FROM saved_alerts
                    ORDER BY id DESC
                    """
                )
                alerts = [
                    {
                        "id": row[0],
                        "tipo": row[1],
                        "detection_method": row[2],
                        "finestra": row[3],
                        "ip": row[4],
                        "anomaly_score": row[5],
                        "motivo": row[6],
                    }
                    for row in cur.fetchall()
                ]

        return {"logs": logs, "alerts": alerts}
    except (psycopg.Error, KeyError) as exc:
        raise HTTPException(status_code=503, detail=f"Errore lettura database: {exc}")


@app.post("/api/logs")
def save_selected_logs(payload: SaveLogsPayload):
    """Salva su PostgreSQL esclusivamente i log selezionati dall'utente e gli avvisi."""
    try:
        inserted_logs = 0
        with _get_db_connection() as conn:
            _ensure_tables(conn)
            with conn.cursor() as cur:
                for item in payload.logs:
                    log_key = str(
                        item.get("id")
                        or f"{item.get('timestamp')}-{item.get('src_ip')}-{item.get('dst_ip')}-{item.get('dst_port')}"
                    )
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
                            item.get("connection_state"),
                        ),
                    )
                    inserted_logs += cur.rowcount

                for alert in payload.alerts:
                    alert_key = str(
                        alert.get("id")
                        or f"{alert.get('tipo')}-{alert.get('finestra')}-{alert.get('ip')}"
                    )
                    cur.execute(
                        """
                        INSERT INTO saved_alerts (
                            alert_key, tipo, detection_method, finestra, ip, anomaly_score, motivo
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (alert_key) DO NOTHING
                        """,
                        (
                            alert_key,
                            alert.get("tipo"),
                            alert.get("detection_method"),
                            alert.get("finestra"),
                            alert.get("ip"),
                            alert.get("anomaly_score"),
                            alert.get("motivo"),
                        ),
                    )
            conn.commit()

        history = get_saved_history()
        return {
            "inserted_logs": inserted_logs,
            "logs": history["logs"],
            "alerts": history["alerts"],
        }
    except (psycopg.Error, KeyError) as exc:
        raise HTTPException(status_code=503, detail=f"Errore salvataggio database: {exc}")