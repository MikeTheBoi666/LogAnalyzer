"""Unit tests for validation metrics; independent of ML models and network captures."""

import json
import tempfile
import unittest
from pathlib import Path

from backend.validation.metrics import (
    utc_window, load_labels, confusion_metrics, evaluate_predictions
)


STARTS = [f"2026-11-25T09:0{i}:00+00:00" for i in range(4)]


def make_event(start, methods, scope="host", host="192.0.2.10", direction="outbound"):
    return {
        "type": "hybrid_event",
        "analysis_scope": scope,
        "host_ip": host,
        "traffic_direction": direction,
        "window_start": start,
        "window_end": "2026-11-25T09:09:00+00:00",
        "evidence": [
            {"detection_method": method, "reason": "test"} for method in methods
        ],
    }


class MetricTests(unittest.TestCase):
    def test_utc_timestamp_equivalence(self):
        self.assertEqual(
            utc_window("2026-11-25T10:00:00+01:00"),
            "2026-11-25T09:00:00+00:00"
        )
        self.assertEqual(utc_window("2026-11-25T09:00:00Z"), STARTS[0])

    def test_reject_naive_datetime(self):
        with self.assertRaises(ValueError):
            utc_window("2026-11-25T09:00:00")

    def test_confusion_matrix_math(self):
        labels = {STARTS[0]: True, STARTS[1]: True, STARTS[2]: False, STARTS[3]: False}
        m = confusion_metrics(labels, {STARTS[0], STARTS[2]})
        self.assertEqual(tuple(m[k] for k in ("TP", "FP", "FN", "TN")), (1, 1, 1, 1))
        self.assertAlmostEqual(m["precision"], 0.5)
        self.assertAlmostEqual(m["recall"], 0.5)
        self.assertAlmostEqual(m["f1"], 0.5)
        self.assertAlmostEqual(m["false_positive_rate"], 0.5)

    def test_both_detectors_and_scope_filter(self):
        labels = {STARTS[0]: True, STARTS[1]: True, STARTS[2]: False, STARTS[3]: False}
        results = {
            "alerts": [
                make_event(STARTS[0], ["isolation_forest", "behavioral_rule"]),
                make_event(STARTS[1], ["behavioral_rule"]),
                make_event(STARTS[2], ["isolation_forest"]),
                make_event(STARTS[3], ["isolation_forest"], host="192.0.2.99"),
                make_event(STARTS[3], ["behavioral_rule"], scope="network", host=None, direction="both"),
            ],
            "ml_statistics": {"host-outbound": {"skipped_windows": 0}},
        }
        evaluation = evaluate_predictions(labels, results, "host", "192.0.2.10")
        counts = evaluation["metrics"]
        self.assertEqual(counts["isolation_forest"]["TP"], 1)
        self.assertEqual(counts["isolation_forest"]["FP"], 1)
        self.assertEqual(counts["behavioral_rule"]["TP"], 2)
        self.assertEqual(counts["hybrid_union"]["FP"], 1)
        self.assertEqual(counts["both_detectors"]["TP"], 1)
        self.assertEqual(counts["both_detectors"]["FP"], 0)

    def test_network_scope_is_separate(self):
        labels = {STARTS[0]: True}
        data = {
            "alerts": [
                make_event(STARTS[0], ["isolation_forest"], "host", "192.0.2.10", "outbound"),
                make_event(STARTS[0], ["behavioral_rule"], "network", None, "both"),
            ],
            "ml_statistics": {"network": {"skipped_windows": 0}},
        }
        report = evaluate_predictions(labels, data, "network")
        self.assertEqual(report["metrics"]["behavioral_rule"]["TP"], 1)
        self.assertEqual(report["metrics"]["isolation_forest"]["TP"], 0)

    def test_zero_precision_recall_yields_zero_f1(self):
        m = confusion_metrics({STARTS[0]: True, STARTS[1]: False}, {STARTS[1]})
        self.assertEqual(m["precision"], 0.0)
        self.assertEqual(m["recall"], 0.0)
        self.assertEqual(m["f1"], 0.0)

    def test_undefined_metrics_are_null(self):
        m = confusion_metrics({STARTS[0]: False}, set())
        self.assertIsNone(m["precision"])
        self.assertIsNone(m["recall"])
        self.assertIsNone(m["f1"])
        self.assertEqual(m["false_positive_rate"], 0)

    def test_labels_parsing_and_duplicate_rejection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "labels.json"
            path.write_text(json.dumps({"windows_detail": [
                {"window_start": STARTS[0], "label": "synthetic_normal"},
                {"window_start": STARTS[1], "label": "synthetic_anomaly"},
            ]}), encoding="utf-8")
            labels = load_labels(path)
            self.assertEqual(labels, {STARTS[0]: False, STARTS[1]: True})
            path.write_text(json.dumps({"windows_detail": [
                {"window_start": STARTS[0], "label": "synthetic_normal"},
                {"window_start": STARTS[0], "label": "synthetic_anomaly"},
            ]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_labels(path)

    def test_reject_missing_evidence(self):
        result = {"alerts": [make_event(STARTS[0], [])]}
        with self.assertRaises(ValueError):
            evaluate_predictions({STARTS[0]: True}, result, "host", "192.0.2.10")


if __name__ == "__main__":
    unittest.main()
