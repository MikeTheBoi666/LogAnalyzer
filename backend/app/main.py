"""API minima per verificare che Docker, FastAPI e PostgreSQL funzionino."""
import os

import psycopg
from fastapi import FastAPI, HTTPException

app = FastAPI(title="Log Analyzer API", version="0.1.0")


@app.get("/api/health")
def health():
    """Controlla la connessione al database, senza esporre le credenziali."""
    try:
        with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=3) as connection:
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
        "detection_engine": "not implemented",
    }
