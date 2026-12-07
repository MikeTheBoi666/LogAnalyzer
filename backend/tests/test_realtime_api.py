"""Test di integrazione per gli endpoint /api/realtime/*."""
import json
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.main import app


class TestRealtimeApi(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.client.post("/api/realtime/stop?flush=false")

    def tearDown(self):
        self.client.post("/api/realtime/stop?flush=false")

    def test_spool_tail_and_http_ingest_lifecycle(self):
        start_res = self.client.post(
            "/api/realtime/start",
            data={
                "mode": "spool_tail",
                "local_subnets": "192.168.1.0/24",
                "spool_path": "/tmp/nonexistent_spool_test.log",
            },
        )
        self.assertEqual(start_res.status_code, 200)
        body = start_res.json()
        self.assertTrue(body["running"])
        self.assertEqual(body["mode"], "spool_tail")

        now = time.time()
        lines = []
        for idx in range(18):
            rec = {
                "ts": now,
                "uid": f"rt-test-{idx}",
                "id.orig_h": "192.168.1.10",
                "id.orig_p": 50000 + idx,
                "id.resp_h": "198.51.100.25",
                "id.resp_p": 1000 + idx,
                "proto": "tcp",
                "duration": 0.05,
                "orig_bytes": 64,
                "resp_bytes": 0,
                "conn_state": "S0",
            }
            lines.append(json.dumps(rec))

        payload = ("\n".join(lines) + "\n").encode("utf-8")
        ingest_res = self.client.post("/api/realtime/ingest", content=payload)
        self.assertEqual(ingest_res.status_code, 200)
        self.assertEqual(ingest_res.json()["statistics"]["valid_events"], 18)

        stop_res = self.client.post("/api/realtime/stop?flush=true")
        self.assertEqual(stop_res.status_code, 200)
        stopped = stop_res.json()
        self.assertFalse(stopped["running"])
        self.assertEqual(stopped["statistics"]["closed_windows"], 1)
        self.assertGreaterEqual(len(stopped["alerts"]), 1)

    def test_spool_file_incremental_append(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool_file = Path(tmpdir) / "conn.log"
            start_res = self.client.post(
                "/api/realtime/start",
                data={
                    "mode": "spool_tail",
                    "local_subnets": "192.168.1.0/24",
                    "spool_path": str(spool_file),
                },
            )
            self.assertEqual(start_res.status_code, 200)

            now = time.time()
            rec = {
                "ts": now,
                "uid": "rt-file-1",
                "id.orig_h": "192.168.1.20",
                "id.orig_p": 51000,
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": 0.1,
                "orig_bytes": 120,
                "resp_bytes": 240,
                "conn_state": "SF",
            }
            spool_file.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            time.sleep(0.5)

            stop_res = self.client.post("/api/realtime/stop?flush=true")
            self.assertEqual(stop_res.status_code, 200)
            self.assertEqual(stop_res.json()["statistics"]["valid_events"], 1)


if __name__ == "__main__":
    unittest.main()