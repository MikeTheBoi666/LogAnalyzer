"""Unit tests for fixture generation and benchmark statistics."""

import json
import tempfile
import unittest
from pathlib import Path

from backend.validation.benchmark_n02 import create_fixed_size_log, summarize


class BenchmarkTests(unittest.TestCase):
    def test_exactly_ten_thousand_records(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "sample.log"
            dest = Path(folder) / "generated.log"
            src.write_text("\n".join(json.dumps({
                "ts": 1795597200.0 + i,
                "id.orig_h": "192.0.2.10",
                "id.resp_h": "198.51.100.1"
            }) for i in range(3)) + "\n", encoding="utf-8")
            self.assertEqual(create_fixed_size_log(src, dest, 10_000), 10_000)
            self.assertEqual(len(dest.read_text(encoding="utf-8").splitlines()), 10_000)

    def test_benchmark_stats(self):
        result = summarize([2.0, 3.0, 1.0], 2.5)
        self.assertEqual(result["median_seconds"], 2.0)
        self.assertEqual(result["max_seconds"], 3.0)
        self.assertFalse(result["all_runs_within_limit"])

    def test_bad_source_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "bad.log"
            dest = Path(folder) / "generated.log"
            src.write_text("not JSON\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                create_fixed_size_log(src, dest, 10_000)


if __name__ == "__main__":
    unittest.main()
