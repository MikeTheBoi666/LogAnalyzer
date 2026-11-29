"""Unit tests for distribution-shift diagnostic helpers (no model or dataset needed)."""
import unittest

from backend.validation.compare_feature_distributions import (
    compare_medians,
    nearest_rank,
    summarize_windows,
)


class DistributionDiagnosticTests(unittest.TestCase):
    def test_percentiles(self):
        self.assertIsNone(nearest_rank([], 0.9))
        self.assertEqual(nearest_rank([5, 1, 4, 2, 3], 0.5), 3)
        self.assertEqual(nearest_rank([5, 1, 4, 2, 3], 0.9), 5)

    def test_excludes_incomplete_port_observations(self):
        valid = {
            "connection_count": 10, "unique_dst_ips": 4,
            "unique_dst_ports": 3, "max_unique_ports_single_dst_ip": 2,
            "dst_port_observed_count": 10,
        }
        incomplete = {**valid, "connection_count": 12, "dst_port_observed_count": 10}
        result = summarize_windows([valid, incomplete])
        self.assertEqual(result["eligible_windows"], 1)
        self.assertEqual(result["excluded_windows"], 1)
        self.assertEqual(result["features"]["connection_count"]["median"], 10)

    def test_median_ratios_are_computed_by_scope(self):
        base = summarize_windows([{
            "connection_count": 10, "unique_dst_ips": 2,
            "unique_dst_ports": 3, "max_unique_ports_single_dst_ip": 1,
            "dst_port_observed_count": 10,
        }])
        cand = summarize_windows([{
            "connection_count": 20, "unique_dst_ips": 4,
            "unique_dst_ports": 6, "max_unique_ports_single_dst_ip": 2,
            "dst_port_observed_count": 20,
        }])
        result = compare_medians({"host_outbound": base, "network": base},
                                 {"host_outbound": cand, "network": cand})
        self.assertEqual(result["host_outbound"]["connection_count"]["candidate_over_baseline"], 2.0)
        self.assertEqual(result["network"]["unique_dst_ips"]["candidate_over_baseline"], 2.0)

    def test_empty_windows_are_handled(self):
        result = summarize_windows([])
        self.assertEqual(result["total_windows"], 0)
        self.assertIsNone(result["features"]["connection_count"]["median"])


if __name__ == "__main__":
    unittest.main()
