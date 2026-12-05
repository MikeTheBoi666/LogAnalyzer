import unittest
from types import SimpleNamespace
from unittest.mock import patch

from backend.validation.calibrate_iforest_v2 import (
    percentile_linear, eligible_window, get_estimator,
    score_windows, calibrate_scores, summarize_evaluation,
    load_session_windows,
)


class FakeEstimator:
    def decision_function(self, X):
        return [-float(row[0]) / 10.0 for row in X]


class CalibrationTests(unittest.TestCase):
    def _window(self, count=10, scope="host", host="192.168.1.2", direction="outbound"):
        return {
            "analysis_scope": scope, "host_ip": host,
            "traffic_direction": direction,
            "window_start": "2026-12-01T10:00:00+00:00",
            "window_end": "2026-12-01T10:01:00+00:00",
            "connection_count": count,
            "dst_port_observed_count": count,
            "unique_dst_ips": 2, "unique_dst_ports": 1,
            "max_unique_ports_single_dst_ip": 1,
        }

    def test_linear_percentiles(self):
        self.assertAlmostEqual(percentile_linear([0, 10, 20], 25), 5)
        self.assertEqual(percentile_linear([3], 99), 3)

    def test_percentile_invalid(self):
        with self.assertRaises(ValueError): percentile_linear([], 95)
        with self.assertRaises(ValueError): percentile_linear([1, 2], 101)

    def test_eligibility(self):
        self.assertTrue(eligible_window(self._window()))
        bad = self._window()
        bad["dst_port_observed_count"] = 0
        self.assertFalse(eligible_window(bad))

    def test_model_bundle_lookup(self):
        est = FakeEstimator()
        self.assertIs(get_estimator({"model": est}), est)
        with self.assertRaises(ValueError): get_estimator({"unknown": est})

    def test_scores_all_including_unflagged(self):
        good = self._window(3)
        bad = self._window(4)
        bad["dst_port_observed_count"] = 3
        result = score_windows([good, bad], {"model": FakeEstimator()})
        self.assertEqual(result["skipped_windows"], 1)
        self.assertEqual(len(result["scores"]), 1)
        self.assertAlmostEqual(result["scores"][0]["anomaly_score"], 0.3)

    def test_conservative_calibration_never_increases_alerts(self):
        scores = [{"anomaly_score": -2.0}] * 30 + [{"anomaly_score": 0.2}]
        result = calibrate_scores(scores, 95)
        self.assertEqual(result["threshold"], 0.0)
        self.assertEqual(result["calibrated_alerts"], result["raw_alerts"])

    def test_positive_calibration_reduces_alerts(self):
        scores = [{"anomaly_score": float(i)} for i in range(40)]
        result = calibrate_scores(scores, 99)
        self.assertLess(result["calibrated_alerts"], result["raw_alerts"])
        self.assertGreater(result["threshold"], 0)

    def test_evaluation_rates(self):
        rows = [{"anomaly_score": 0.2}, {"anomaly_score": -0.5}]
        result = summarize_evaluation(rows, 0.5)
        self.assertEqual(result["raw_alerts"], 1)
        self.assertEqual(result["calibrated_alerts"], 0)

    def test_feature_order_mismatch(self):
        with self.assertRaises(ValueError):
            score_windows([self._window()], {"model": FakeEstimator(), "feature_names": ["incorrect"]})


if __name__ == "__main__":
    unittest.main()
