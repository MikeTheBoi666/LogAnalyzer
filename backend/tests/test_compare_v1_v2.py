"""Tests for comparing v1 and v2 without replacing installed models."""

import tempfile
import unittest
from pathlib import Path

from backend.validation.compare_v1_v2 import compare_versions


class VersionComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.models = self.root / "models"
        self.models.mkdir()
        self.capture = self.root / "capture.log"
        self.capture.write_text("{}\n", encoding="utf-8")
        for basename in ("host_outbound_iforest", "network_iforest"):
            (self.models / f"{basename}.joblib").write_text("v1", encoding="utf-8")
            (self.models / f"{basename}_v2.joblib").write_text("v2", encoding="utf-8")

    def fake_analyze(self, file_path, local_subnets, model_dir):
        marker = (Path(model_dir) / "host_outbound_iforest.joblib").read_text(encoding="utf-8")
        flagged = 4 if marker == "v1" else 2
        return {
            "status": "completed",
            "summary": {"valid_events": 100},
            "ml_statistics": {
                "host-outbound": {"input_windows": 20, "analyzed_windows": 20, "skipped_windows": 0, "alerts": flagged},
                "network": {"input_windows": 10, "analyzed_windows": 10, "skipped_windows": 0, "alerts": flagged},
            },
        }

    def test_comparison_uses_both_versions_and_keeps_model_files(self):
        report = compare_versions(self.capture, ["192.168.1.0/24"], self.models,
                                  self.root / "report.json", analyze_fn=self.fake_analyze)
        self.assertEqual(report["versions"]["v1"]["by_profile"]["host-outbound"]["flagged_ratio"], 0.2)
        self.assertEqual(report["versions"]["v2"]["by_profile"]["host-outbound"]["flagged_ratio"], 0.1)
        self.assertEqual((self.models / "host_outbound_iforest.joblib").read_text(), "v1")
        self.assertEqual((self.models / "host_outbound_iforest_v2.joblib").read_text(), "v2")
        self.assertTrue((self.root / "report.json").exists())

    def test_missing_v2_model_fails(self):
        (self.models / "network_iforest_v2.joblib").unlink()
        with self.assertRaises(FileNotFoundError):
            compare_versions(self.capture, ["192.168.1.0/24"], self.models,
                             self.root / "report.json", analyze_fn=self.fake_analyze)


if __name__ == "__main__":
    unittest.main()
