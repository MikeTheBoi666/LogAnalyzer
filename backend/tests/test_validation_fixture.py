"""Verify the bundled synthetic Zeek fixture and label integrity."""

import json
from pathlib import Path
import unittest

from backend.validation.metrics import load_labels


ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "validation_fixtures"


class FixtureIntegrityTests(unittest.TestCase):
    def test_expected_records_and_labels(self):
        source = FIXTURE_DIR / "test_conn.log"
        labels_path = FIXTURE_DIR / "test_conn_labels.json"
        self.assertTrue(source.is_file())
        self.assertTrue(labels_path.is_file())
        with source.open(encoding="utf-8") as handle:
            records = sum(1 for line in handle if line.strip())
        self.assertEqual(records, 10041)
        labels = load_labels(labels_path)
        self.assertEqual(len(labels), 120)
        self.assertEqual(sum(labels.values()), 8)
        self.assertEqual(sum(not v for v in labels.values()), 112)

    def test_json_lines_all_valid_objects(self):
        path = FIXTURE_DIR / "test_conn.log"
        with path.open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, 1):
                record = json.loads(line)
                self.assertIsInstance(record, dict, f"Line {number}")
                self.assertIn("ts", record)
                self.assertIn("id.orig_h", record)
                self.assertIn("id.resp_h", record)


if __name__ == "__main__":
    unittest.main()
