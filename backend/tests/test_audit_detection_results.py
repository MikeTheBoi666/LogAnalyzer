"""Unit tests for optional diagnostic audit of exported hybrid results."""
import unittest
from backend.validation.audit_detection_results import audit_results


class AuditDetectionResultsTests(unittest.TestCase):
    def make_event(self, scope="host", ip="192.0.2.10", direction="outbound", minute="00", methods=("isolation_forest",)):
        return {
            "analysis_scope": scope,
            "host_ip": ip,
            "traffic_direction": direction,
            "window_start": f"2026-11-29T15:{minute}:00+00:00",
            "window_end": f"2026-11-29T15:{int(minute)+1:02d}:00+00:00",
            "evidence": [{"detection_method": method, "anomaly_score": 0.12, "model_version": "v1"} if method == "isolation_forest" else {"detection_method": method} for method in methods],
        }

    def source(self, alerts, host_n=2, net_n=2):
        return {"ml_statistics": {"host-outbound": {"analyzed_windows": host_n}, "network": {"analyzed_windows": net_n}}, "alerts": alerts}

    def test_distinct_scopes_and_corroboration(self):
        events = [
            self.make_event(methods=("isolation_forest", "behavioral_rule")),
            self.make_event(scope="network", ip=None, direction="both"),
        ]
        report = audit_results(self.source(events))
        self.assertEqual(report["profiles"]["host-outbound"]["flagged_rate"], 0.5)
        self.assertEqual(report["profiles"]["network"]["flagged_rate"], 0.5)
        self.assertEqual(report["profiles"]["host-outbound"]["corroborated_by_behavioral_rule"], 1)
        self.assertEqual(report["profiles"]["network"]["corroborated_by_behavioral_rule"], 0)

    def test_behavioral_only_is_not_ml(self):
        ev = self.make_event(methods=("behavioral_rule",))
        report = audit_results(self.source([ev]))
        self.assertEqual(report["profiles"]["host-outbound"]["flagged_windows"], 0)

    def test_empty_input(self):
        report = audit_results(self.source([]))
        self.assertEqual(report["profiles"]["network"]["flagged_rate"], 0.0)

    def test_zero_analyzed_has_null_rate(self):
        report = audit_results(self.source([], host_n=0, net_n=0))
        self.assertIsNone(report["profiles"]["host-outbound"]["flagged_rate"])

    def test_different_hosts_same_minute_are_distinct(self):
        events = [self.make_event(), self.make_event(ip="192.0.2.11")]
        report = audit_results(self.source(events))
        self.assertEqual(report["profiles"]["host-outbound"]["flagged_windows"], 2)
        self.assertEqual(len(report["profiles"]["host-outbound"]["flagged_windows_by_host"]), 2)

    def test_missing_stats_rejected(self):
        with self.assertRaises(ValueError):
            audit_results({"alerts": [], "ml_statistics": {}})

    def test_count_exceeding_analyzed_rejected(self):
        with self.assertRaises(ValueError):
            audit_results(self.source([self.make_event()], host_n=0))


if __name__ == "__main__":
    unittest.main()
