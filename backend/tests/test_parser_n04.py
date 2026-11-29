"""NFR N04: 5% malformed Zeek records must not block the 95% valid ones.

This test requires the existing project parser. No detector code is modified.
"""

import json
from pathlib import Path
import tempfile
import unittest

try:
    from backend.app.analysis.parsers.connection_parser import parse_connection_log
except ModuleNotFoundError:
    parse_connection_log = None


@unittest.skipIf(parse_connection_log is None, "Requires the project's connection_parser.py")
class ParserReliabilityTests(unittest.TestCase):
    def test_five_percent_malformed_lines(self):
        good = []
        for i in range(95):
            good.append(json.dumps({
                "ts": 1795597200.0 + i,
                "uid": f"C_N04_{i:03d}",
                "id.orig_h": "192.0.2.10",
                "id.orig_p": 30000 + i,
                "id.resp_h": "198.51.100.20",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": 0.1,
                "orig_bytes": 150,
                "resp_bytes": 450,
                "conn_state": "SF",
            }))
        # Each malformed row is deliberately invalid JSON (not an empty line).
        broken = ["{invalid", "not json", '{"ts":', "[] trailing", "NULL garbage"]
        lines = good + broken
        self.assertEqual(len(lines), 100)

        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "n04_conn.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            events, invalid = parse_connection_log(log_path)

        self.assertEqual(len(events), 95, "All valid rows should survive parsing")
        self.assertEqual(len(invalid), 5, "All malformed rows should be reported")
        self.assertEqual(events[0]["src_ip"], "192.0.2.10")
        self.assertEqual(events[0]["conn_state"], "SF")


if __name__ == "__main__":
    unittest.main()
