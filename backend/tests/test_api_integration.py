"""Test automatici di integrazione per API FastAPI, Analysis Layer e persistenza PostgreSQL."""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg
from fastapi.testclient import TestClient

# Permette l'esecuzione sia dalla root del repo sia dentro /app nel container
ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
if BACKEND_DIR.exists() and str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
elif str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import app.main as main_module  # noqa: E402
from app.pcap_converter import ZeekUnavailableError  # noqa: E402


class _FakeCursor:
    """Cursore in-memory che simula le query SQL di saved_logs e saved_alerts."""

    def __init__(self, store: dict, conn: "_FakeConnection | None" = None):
        self.store = store
        self.conn = conn
        self._results = []
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def execute(self, query: str, params=None):
        sql = " ".join(query.strip().split())
        self._results = []
        self.rowcount = 0

        if sql == "SELECT 1":
            self._results = [(1,)]
        elif sql.startswith("INSERT INTO saved_logs"):
            if self.conn is not None:
                self.conn.committed = False
            log_key = params[0]
            if log_key not in self.store["logs_by_key"]:
                self.store["log_seq"] += 1
                self.store["logs_by_key"][log_key] = (self.store["log_seq"], params)
                self.rowcount = 1
        elif sql.startswith("INSERT INTO saved_alerts"):
            if self.conn is not None:
                self.conn.committed = False
            if self.store.get("fail_on_alert_insert"):
                raise psycopg.OperationalError("simulated DB failure during alert insert")
            alert_key = params[0]
            details_dict = json.loads(params[7]) if params[7] else None
            if alert_key not in self.store["alerts_by_key"]:
                self.store["alert_seq"] += 1
                self.store["alerts_by_key"][alert_key] = (
                    self.store["alert_seq"],
                    (
                        params[0],
                        params[1],
                        params[2],
                        params[3],
                        params[4],
                        params[5],
                        params[6],
                        details_dict,
                    ),
                )
                self.rowcount = 1
            else:
                seq, existing = self.store["alerts_by_key"][alert_key]
                merged_details = existing[7] if existing[7] is not None else details_dict
                updated = existing[:7] + (merged_details,)
                self.store["alerts_by_key"][alert_key] = (seq, updated)
        elif "FROM saved_logs" in sql:
            ordered = sorted(
                self.store["logs_by_key"].values(),
                key=lambda item: item[0],
                reverse=True,
            )
            self._results = [row for _, row in ordered]
        elif "FROM saved_alerts" in sql:
            ordered = sorted(
                self.store["alerts_by_key"].values(),
                key=lambda item: item[0],
                reverse=True,
            )
            self._results = [row for _, row in ordered]

    def fetchone(self):
        return self._results[0] if self._results else None

    def fetchall(self):
        return list(self._results)


class _FakeConnection:
    """Connessione PostgreSQL isolata in memoria per i test."""

    def __init__(self, store: dict):
        self.store = store
        self.committed = False
        self.rolled_back = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def cursor(self):
        return _FakeCursor(self.store, self)

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


def _build_sample_zeek_jsonl() -> bytes:
    """Genera 130 eventi Zeek JSON Lines validi su 192.168.1.0/24 (BR-001 + BR-002 + ML)."""
    lines = []
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080]
    base_ts_1 = 1795966500.0
    for idx, port in enumerate(ports, start=1):
        lines.append(
            json.dumps(
                {
                    "ts": base_ts_1 + idx,
                    "uid": f"Cscan{idx:03d}",
                    "id.orig_h": "192.168.1.10",
                    "id.orig_p": 50000 + idx,
                    "id.resp_h": "93.184.216.34",
                    "id.resp_p": port,
                    "proto": "tcp",
                    "duration": 0.12,
                    "orig_bytes": 120,
                    "resp_bytes": 64,
                    "conn_state": "SF",
                }
            )
        )

    base_ts_2 = 1795966560.0
    for idx in range(115):
        lines.append(
            json.dumps(
                {
                    "ts": base_ts_2 + (idx % 59),
                    "uid": f"Cburst{idx:03d}",
                    "id.orig_h": "192.168.1.2",
                    "id.orig_p": 40000 + idx,
                    "id.resp_h": f"8.8.{(idx % 4) + 1}.{(idx % 20) + 1}",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": 0.35,
                    "orig_bytes": 512,
                    "resp_bytes": 2048,
                    "conn_state": "SF",
                }
            )
        )

    return ("\n".join(lines) + "\n").encode("utf-8")


class TestApiIntegration(unittest.TestCase):
    """Suite di verifica end-to-end del contratto API, errori e persistenza."""

    @classmethod
    def setUpClass(cls):
        # Disposable v1 models: API tests must not depend on private production captures
        # or on the installed runtime mode. Real artifacts are validated separately.
        from backend.app.analysis.detection.isolation_forest import train_isolation_forest, save_model
        cls.models = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.models.cleanup)
        cls.model_dir = Path(cls.models.name)
        rows = [dict(source_type='connection', window_start='2026-01-01T00:00:00+00:00',
                     window_end='2026-01-01T00:01:00+00:00', connection_count=2 + i % 4,
                     unique_dst_ips=1 + i % 2, unique_dst_ports=1 + i % 2,
                     max_unique_ports_single_dst_ip=1 + i % 2,
                     dst_port_observed_count=2 + i % 4) for i in range(60)]
        for profile, filename in [('host-outbound', 'host_outbound_iforest.joblib'), ('network', 'network_iforest.joblib')]:
            bundle, _ = train_isolation_forest(rows)
            bundle['analysis_scope'] = profile
            save_model(bundle, cls.model_dir / filename)

    def setUp(self):
        mode = patch.dict('os.environ', {'LOG_ANALYZER_ML_MODE': 'v1', 'LOG_ANALYZER_BR004': '0'})
        model_dir = patch.object(main_module, 'MODEL_DIR', self.model_dir)
        mode.start(); self.addCleanup(mode.stop)
        model_dir.start(); self.addCleanup(model_dir.stop)
        self.db_store = {
            "log_seq": 0,
            "alert_seq": 0,
            "logs_by_key": {},
            "alerts_by_key": {},
        }
        self.last_connection = None
        auth = patch.dict("os.environ", {"LOG_ANALYZER_API_TOKEN": "a" * 64})
        auth.start(); self.addCleanup(auth.stop)
        self.client = TestClient(main_module.app, headers={"X-API-Token": "a" * 64})

    def _fake_connect(self):
        self.last_connection = _FakeConnection(self.db_store)
        return self.last_connection

    def test_a_health_endpoint_ok_and_db_unavailable(self):
        with patch.object(main_module, "_get_db_connection", side_effect=self._fake_connect):
            res_ok = self.client.get("/api/health")
            self.assertEqual(res_ok.status_code, 200)
            self.assertEqual(res_ok.json(), {"status": "ok", "database": "connected"})

        with patch.object(
            main_module,
            "_get_db_connection",
            side_effect=psycopg.OperationalError("connection refused"),
        ):
            res_down = self.client.get("/api/health")
            self.assertEqual(res_down.status_code, 503)

    def test_b_c_d_analyze_valid_log_and_hybrid_evidence(self):
        payload_bytes = _build_sample_zeek_jsonl()
        response = self.client.post(
            "/api/analyze",
            files={"file": ("test_hybrid_conn.log", io.BytesIO(payload_bytes), "text/plain")},
            data={"local_subnets": "192.168.1.0/24"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()

        # Contratto risposta
        self.assertIn("logs", body)
        self.assertIn("alerts", body)
        self.assertIn("summary", body)
        self.assertEqual(len(body["logs"]), 130)
        self.assertEqual(body["logs"][0]["conn_state"], "SF")
        self.assertEqual(body["summary"]["local_subnets"], ["192.168.1.0/24"])
        self.assertIn("ml_statistics", body["summary"])
        self.assertIn("host-outbound", body["summary"]["ml_statistics"])
        self.assertIn("network", body["summary"]["ml_statistics"])

        # Evento ibrido con due evidenze e campi legacy UI
        hybrid_alerts = [a for a in body["alerts"] if a.get("detected_by_both")]
        self.assertGreaterEqual(len(hybrid_alerts), 2)
        sample_hybrid = hybrid_alerts[0]
        for legacy_key in ("id", "tipo", "detection_method", "finestra", "ip", "anomaly_score", "motivo"):
            self.assertIn(legacy_key, sample_hybrid)
        self.assertEqual(len(sample_hybrid["evidence"]), 2)

    def test_e_subnet_validation_returns_422(self):
        payload_bytes = _build_sample_zeek_jsonl()

        for bad_subnet in ("", "   ", "192.168.1.10", "999.999.1.0/24", "10.0.0.0/24"):
            res = self.client.post(
                "/api/analyze",
                files={"file": ("conn.log", io.BytesIO(payload_bytes), "text/plain")},
                data={"local_subnets": bad_subnet},
            )
            self.assertEqual(res.status_code, 422, f"Expected 422 for subnet '{bad_subnet}'")

    def test_f_empty_oversized_and_malformed_files(self):
        # File vuoto -> 400
        res_empty = self.client.post(
            "/api/analyze",
            files={"file": ("empty.log", io.BytesIO(b""), "text/plain")},
            data={"local_subnets": "192.168.1.0/24"},
        )
        self.assertEqual(res_empty.status_code, 400)

        # File oltre il limite dimensione -> 413
        with patch.object(main_module, "MAX_UPLOAD_SIZE_BYTES", 64):
            res_big = self.client.post(
                "/api/analyze",
                files={"file": ("big.log", io.BytesIO(b"x" * 128), "text/plain")},
                data={"local_subnets": "192.168.1.0/24"},
            )
            self.assertEqual(res_big.status_code, 413)

        # File Zeek TSV o JSON Lines invalido -> 422
        res_tsv = self.client.post(
            "/api/analyze",
            files={"file": ("tsv.log", io.BytesIO(b"#separator \\x09\n"), "text/plain")},
            data={"local_subnets": "192.168.1.0/24"},
        )
        self.assertEqual(res_tsv.status_code, 422)

        res_bad_json = self.client.post(
            "/api/analyze",
            files={"file": ("bad.log", io.BytesIO(b"not-valid-json\n"), "text/plain")},
            data={"local_subnets": "192.168.1.0/24"},
        )
        self.assertEqual(res_bad_json.status_code, 422)

    def test_g_missing_ml_model_returns_explicit_503_error(self):
        payload_bytes = _build_sample_zeek_jsonl()
        with tempfile.TemporaryDirectory() as empty_models_dir:
            with patch.object(main_module, "MODEL_DIR", Path(empty_models_dir)):
                res = self.client.post(
                    "/api/analyze",
                    files={"file": ("conn.log", io.BytesIO(payload_bytes), "text/plain")},
                    data={"local_subnets": "192.168.1.0/24"},
                )
                self.assertEqual(res.status_code, 503)
                self.assertNotIn(empty_models_dir, res.json().get("detail", ""))

    def test_h_save_deduplication_and_jsonb_persistence(self):
        # Pre-popola un alert storico legacy senza details e con anomaly_score=None
        self.db_store["alert_seq"] = 1
        self.db_store["alerts_by_key"]["legacy-1"] = (
            1,
            (
                "legacy-1",
                "Possibile Port Scan (BR-001)",
                "Regole comportamentali",
                "2025-11-21T10:30:00+00:00 → 2025-11-21T10:31:00+00:00",
                "10.0.0.50",
                None,
                "Legacy alert senza JSONB",
                None,
            ),
        )

        payload_bytes = _build_sample_zeek_jsonl()
        first_run = self.client.post(
            "/api/analyze",
            files={"file": ("capture_a.log", io.BytesIO(payload_bytes), "text/plain")},
            data={"local_subnets": "192.168.1.0/24"},
        ).json()

        # Caricamento dello stesso contenuto con nome file diverso -> stessi ID deterministici
        second_run = self.client.post(
            "/api/analyze",
            files={"file": ("capture_renamed.log", io.BytesIO(payload_bytes), "text/plain")},
            data={"local_subnets": "192.168.1.0/24"},
        ).json()
        self.assertEqual(first_run["logs"][0]["id"], second_run["logs"][0]["id"])
        self.assertEqual(first_run["alerts"][0]["id"], second_run["alerts"][0]["id"])

        with patch.object(main_module, "_get_db_connection", side_effect=self._fake_connect):
            # Salvataggio selettivo dei primi 3 log + alert ibridi
            save_res_1 = self.client.post(
                "/api/logs",
                json={
                    "logs": first_run["logs"][:3],
                    "alerts": first_run["alerts"],
                },
            )
            self.assertEqual(save_res_1.status_code, 200)
            self.assertEqual(save_res_1.json()["inserted_logs"], 3)

            # Re-invio degli stessi record (anche da file rinominato) -> 0 duplicati inseriti
            save_res_2 = self.client.post(
                "/api/logs",
                json={
                    "logs": second_run["logs"][:3],
                    "alerts": second_run["alerts"],
                },
            )
            self.assertEqual(save_res_2.status_code, 200)
            self.assertEqual(save_res_2.json()["inserted_logs"], 0)

            # Lettura storico: verifica conservazione SF, details JSONB e compatibilità legacy
            history = self.client.get("/api/logs").json()
            self.assertEqual(len(history["logs"]), 3)
            self.assertEqual(history["logs"][0]["conn_state"], "SF")

            by_id = {a["id"]: a for a in history["alerts"]}
            self.assertIn("legacy-1", by_id)
            self.assertIsNone(by_id["legacy-1"]["anomaly_score"])
            self.assertEqual(by_id["legacy-1"]["evidence"], [])

            hybrid_saved = [a for a in history["alerts"] if a.get("detected_by_both")]
            self.assertGreaterEqual(len(hybrid_saved), 2)
            self.assertEqual(len(hybrid_saved[0]["evidence"]), 2)
            self.assertEqual(
                hybrid_saved[0]["dataset_sha256"],
                first_run["summary"]["dataset_sha256"],
            )

    def test_i_alert_key_distinguishes_different_datasets_and_model_versions(self):
        sample_event = [
            {
                "analysis_scope": "host",
                "host_ip": "192.168.1.10",
                "traffic_direction": "outbound",
                "window_start": "2026-12-01T10:00:00+00:00",
                "window_end": "2026-12-01T10:01:00+00:00",
                "detected_by_both": False,
                "detection_methods": ["isolation_forest"],
                "rule_ids": [],
                "max_anomaly_score": 0.12,
                "evidence": [{"reason": "Anomalia ML", "model_version": "v1"}],
            }
        ]
        sample_event_v2 = [
            {
                **sample_event[0],
                "evidence": [{"reason": "Anomalia ML", "model_version": "v2"}],
            }
        ]

        a_ds1_v1 = main_module._format_hybrid_events(sample_event, dataset_sha256="aaaa1111bbbb2222")[0]
        a_ds2_v1 = main_module._format_hybrid_events(sample_event, dataset_sha256="cccc3333dddd4444")[0]
        a_ds1_v2 = main_module._format_hybrid_events(sample_event_v2, dataset_sha256="aaaa1111bbbb2222")[0]

        self.assertNotEqual(a_ds1_v1["id"], a_ds2_v1["id"])
        self.assertNotEqual(a_ds1_v1["id"], a_ds1_v2["id"])
        self.assertEqual(a_ds1_v2["model_versions"], ["v2"])

    def test_j_save_logs_executes_rollback_on_db_error(self):
        self.db_store["fail_on_alert_insert"] = True
        with patch.object(main_module, "_get_db_connection", side_effect=self._fake_connect):
            res = self.client.post(
                "/api/logs",
                json={
                    "logs": [
                        {
                            "id": "log-rollback-1",
                            "timestamp": "2026-12-01T10:00:01+00:00",
                            "src_ip": "192.168.1.10",
                            "dst_ip": "8.8.8.8",
                            "dst_port": 443,
                            "protocol": "tcp",
                            "conn_state": "SF",
                        }
                    ],
                    "alerts": [{"id": "hyb-host-err", "tipo": "Test", "finestra": "w", "motivo": "m"}],
                },
            )
            self.assertEqual(res.status_code, 503)
            self.assertIsNotNone(self.last_connection)
            self.assertTrue(self.last_connection.rolled_back)
            self.assertFalse(self.last_connection.committed)

    def test_k_pcap_upload_conversion_and_error_handling(self):
        zeek_bytes = _build_sample_zeek_jsonl()
        fake_pcapng = b"\x0a\x0d\x0d\x0a" + b"\x00" * 64

        def _fake_zeek_convert(pcap_path: Path, output_path: Path) -> int:
            output_path.write_bytes(zeek_bytes)
            return 130

        # 1) Conversione PCAPNG riuscita -> 200 OK
        with patch.object(main_module, "convert_pcap_to_zeek_jsonl", side_effect=_fake_zeek_convert):
            res_ok = self.client.post(
                "/api/analyze",
                files={"file": ("capture.pcapng", io.BytesIO(fake_pcapng), "application/octet-stream")},
                data={"local_subnets": "192.168.1.0/24"},
            )
            self.assertEqual(res_ok.status_code, 200, res_ok.text)
            body = res_ok.json()
            self.assertEqual(body["summary"]["input_format"], "pcap")
            self.assertEqual(len(body["logs"]), 130)

        # 2) Header PCAP non valido -> 422 Unprocessable Entity
        res_bad = self.client.post(
            "/api/analyze",
            files={"file": ("corrupt.pcap", io.BytesIO(b"not-a-pcap-file"), "application/octet-stream")},
            data={"local_subnets": "192.168.1.0/24"},
        )
        self.assertEqual(res_bad.status_code, 422)

        # 3) Zeek CLI non disponibile -> 503 Service Unavailable
        with patch.object(
            main_module,
            "convert_pcap_to_zeek_jsonl",
            side_effect=ZeekUnavailableError("Convertitore Zeek non disponibile"),
        ):
            res_no_zeek = self.client.post(
                "/api/analyze",
                files={"file": ("capture.pcap", io.BytesIO(fake_pcapng), "application/octet-stream")},
                data={"local_subnets": "192.168.1.0/24"},
            )
            self.assertEqual(res_no_zeek.status_code, 503)


if __name__ == "__main__":
    unittest.main()