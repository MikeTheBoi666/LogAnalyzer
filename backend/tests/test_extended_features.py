"""Test delle feature candidate e retrocompatibilità del vettore ML."""
import json
import unittest
from datetime import datetime, timedelta, timezone

from backend.app.analysis.features.connection_features import extract_connection_features
from backend.app.analysis.features.extended_features import CANDIDATE_FEATURE_NAMES
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.app.analysis.detection.isolation_forest import FEATURE_NAMES, _to_feature_vector
from backend.app.analysis.parsers.connection_parser import normalize_connection
from backend.validation.inspect_extended_features import summarize_features


def event(sec=0, **changes):
    value = {
        "timestamp": (datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(seconds=sec)).isoformat(),
        "source_type": "connection", "src_ip": "192.168.1.10",
        "dst_ip": "192.0.2.1", "dst_port": 443, "protocol": "tcp",
        "connection_state": "SF", "duration": 2.0,
        "bytes_sent": 10, "bytes_received": 20,
    }
    value.update(changes)
    return value


def window(*events):
    return extract_connection_features(events)[0]


class ExtendedFeatureTests(unittest.TestCase):
    def test_horizontal_scan_unique_targets_and_source(self):
        w = window(event(), event(1, dst_ip="192.0.2.2"), event(2),
                   event(3, src_ip="192.168.1.11", dst_ip="192.0.2.3"))
        self.assertEqual(w["max_unique_dst_ips_single_port"], 2)
        self.assertEqual(w["max_horizontal_src_ip"], "192.168.1.10")
        self.assertEqual(w["max_horizontal_dst_port"], 443)

    def test_horizontal_does_not_mix_protocol_or_port(self):
        w = window(event(), event(1, protocol="udp", dst_ip="192.0.2.2"),
                   event(2, dst_port=80, dst_ip="192.0.2.3"))
        self.assertEqual(w["max_unique_dst_ips_single_port"], 1)

    def test_no_transport_port(self):
        w = window(event(protocol="icmp", dst_port=None))
        self.assertIsNone(w["max_unique_dst_ips_single_port"])
        self.assertEqual(w["horizontal_observed_count"], 0)

    def test_tcp_ratios_and_coverage(self):
        w = window(event(connection_state="S0"), event(1, connection_state="REJ"),
                   event(2), event(3, connection_state=None),
                   event(4, connection_state="S0", protocol="udp"),
                   event(5, connection_state="OTH"))
        self.assertEqual(w["tcp_connection_count"], 5)
        self.assertEqual(w["tcp_state_observed_count"], 3)
        self.assertAlmostEqual(w["failed_connection_ratio"], 2/3)
        self.assertAlmostEqual(w["syn_only_ratio"], 1/3)

    def test_missing_state_and_udp_not_zero(self):
        w = window(event(connection_state=None), event(1, protocol="udp"))
        self.assertIsNone(w["failed_connection_ratio"])
        self.assertIsNone(w["syn_only_ratio"])
        self.assertEqual(w["tcp_state_observed_count"], 0)

    def test_legacy_state_key(self):
        w = window(event(connection_state=None, conn_state="RSTOS0"))
        self.assertEqual(w["failed_connection_ratio"], 1)
        self.assertEqual(w["syn_only_ratio"], 0)

    def test_duration_and_missing_values(self):
        w = window(event(duration=2), event(1, duration=None), event(2, duration=4))
        self.assertEqual(w["mean_duration"], 3)
        self.assertEqual(w["std_duration"], 1)
        self.assertIsNone(window(event(duration=None))["std_duration"])

    def test_bytes_use_observed_values_and_matched_pairs(self):
        w = window(event(bytes_sent=0, bytes_received=0),
                   event(1, bytes_sent=20, bytes_received=None),
                   event(2, bytes_sent=None, bytes_received=4))
        self.assertEqual(w["mean_bytes_sent"], 10)
        self.assertEqual(w["mean_bytes_received"], 2)
        self.assertEqual(w["byte_pair_observed_count"], 1)
        self.assertEqual(w["bytes_sent_received_ratio"], 1)
        self.assertIsNone(window(event(bytes_sent=None, bytes_received=None))["bytes_sent_received_ratio"])
        self.assertEqual(window(event(bytes_sent=10, bytes_received=0))["bytes_sent_received_ratio"], 11)

    def test_concentration(self):
        w = window(event(), event(1), event(2, dst_ip="192.0.2.2"))
        self.assertAlmostEqual(w["destination_concentration"], 2/3)

    def test_interarrival_order_and_window_boundary(self):
        w, nxt = extract_connection_features([event(15), event(0), event(5), event(60)])
        self.assertEqual(w["interarrival_time_mean"], 7.5)
        self.assertEqual(w["interarrival_time_std"], 2.5)
        self.assertEqual(w["interarrival_observed_count"], 2)
        self.assertIsNone(nxt["interarrival_time_mean"])
        self.assertIsNone(window(event(), event(5))["interarrival_time_std"])

    def test_host_and_network_isolation(self):
        events = [event(), event(1, src_ip="192.168.1.11", dst_ip="192.168.1.10")]
        net, hosts = extract_network_and_host_features(events, ["192.168.1.0/24"])
        self.assertEqual(net[0]["connection_count"], 2)
        self.assertEqual(net[0]["max_unique_dst_ips_single_port"], 1)
        self.assertEqual(len(hosts), 3)
        self.assertTrue(all(w["connection_count"] == 1 for w in hosts))
        self.assertTrue(all(w["interarrival_time_mean"] is None for w in hosts))

    def test_parser_integration_and_legacy_vector(self):
        record = {"ts": 1760000000, "uid": "demo", "id.orig_h": "192.168.1.10",
                  "id.orig_p": 12345, "id.resp_h": "192.0.2.1", "id.resp_p": 443,
                  "proto": "tcp", "conn_state": "S0", "duration": 0.0,
                  "orig_bytes": 0, "resp_bytes": 0}
        w = window(normalize_connection(record))
        self.assertEqual(w["failed_connection_ratio"], 1)
        self.assertEqual(tuple(FEATURE_NAMES), CANDIDATE_FEATURE_NAMES[:4])
        self.assertEqual(_to_feature_vector(w), [1, 1, 1, 1])
        self.assertEqual(len(CANDIDATE_FEATURE_NAMES), 15)
        self.assertTrue(set(CANDIDATE_FEATURE_NAMES).issubset(w))
        json.dumps(w, allow_nan=False)

    def test_feature_coverage_counts_zero_as_observed(self):
        stats = summarize_features([window(event()), window(event(connection_state=None))])
        self.assertEqual(stats["features"]["failed_connection_ratio"]["observed"], 1)
        self.assertEqual(stats["features"]["failed_connection_ratio"]["median"], 0)
        self.assertEqual(stats["complete_candidate_windows"], 0)

    def test_empty_coverage(self):
        stats = summarize_features([])
        self.assertEqual(stats["windows"], 0)
        self.assertIsNone(stats["features"]["connection_count"]["coverage"])


if __name__ == "__main__":
    unittest.main()
