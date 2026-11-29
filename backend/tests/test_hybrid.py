
import unittest

from backend.app.analysis.detection.hybrid import (
    correlate_alerts
)


# Contesto comune dei nostri alert sintetici.
BASE = {
    "analysis_scope": "host",
    "host_ip": "192.168.1.2",
    "traffic_direction": "outbound",
    "window_start": "2026-11-29T15:35:00+00:00",
    "window_end": "2026-11-29T15:36:00+00:00",
}


def make_ml_alert(**changes):
    """
    Genera un alert simile a quelli prodotti
    dal nostro Isolation Forest Engine.
    """
    alert = {
        **BASE,
        "type": "statistical_anomaly",
        "detection_method": "isolation_forest",
        "model_version": "iforest-connections-v1",
        "anomaly_score": 0.094,
        "features_used": {
            "connection_count": 246,
            "unique_dst_ips": 27,
            "unique_dst_ports": 4,
            "max_unique_ports_single_dst_ip": 1,
        },
    }

    alert.update(changes)
    return alert


def make_behavioral_alert(**changes):
    """
    Genera un alert della regola BR-002.
    """
    alert = {
        **BASE,
        "type": "high_connection_volume",
        "detection_method": "behavioral_rule",
        "rule_id": "BR-002",
        "observed_value": 246,
        "threshold": 100,
    }

    alert.update(changes)
    return alert


class HybridDetectionTests(unittest.TestCase):

    def test_same_host_and_window_are_correlated(self):
        """
        Due motori segnalano la stessa finestra:
        deve essere prodotto un solo evento.
        """
        ml = make_ml_alert()
        behavioral = make_behavioral_alert()

        result = correlate_alerts(
            [ml], [behavioral]
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["alert_count"], 2)
        self.assertTrue(result[0]["detected_by_both"])
        self.assertEqual(result[0]["priority"], "medium")
        self.assertEqual(len(result[0]["evidence"]), 2)

    def test_different_hosts_are_not_correlated(self):
        """
        Due dispositivi differenti devono
        produrre eventi indipendenti.
        """
        ml = make_ml_alert(
            host_ip="192.168.1.2"
        )

        behavioral = make_behavioral_alert(
            host_ip="192.168.1.11"
        )

        result = correlate_alerts(
            [ml], [behavioral]
        )

        self.assertEqual(len(result), 2)

    def test_network_and_host_remain_separate(self):
        """
        Un'anomalia dell'intera rete non deve
        essere fusa con un'anomalia host-level.
        """
        ml = make_ml_alert()

        behavioral = make_behavioral_alert(
            analysis_scope="network",
            host_ip=None,
            traffic_direction="both"
        )

        result = correlate_alerts(
            [ml], [behavioral]
        )

        self.assertEqual(len(result), 2)

    def test_different_windows_remain_separate(self):
        """
        Due finestre temporali differenti
        rappresentano eventi distinti.
        """
        ml = make_ml_alert()

        behavioral = make_behavioral_alert(
            window_start="2026-11-29T15:36:00+00:00",
            window_end="2026-11-29T15:37:00+00:00"
        )

        result = correlate_alerts(
            [ml], [behavioral]
        )

        self.assertEqual(len(result), 2)

    def test_ml_only_alert_is_preserved(self):
        """
        Un alert generato soltanto da Isolation
        Forest non deve essere eliminato.
        """
        result = correlate_alerts(
            [make_ml_alert()], []
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["priority"], "low")
        self.assertFalse(result[0]["detected_by_both"])

    def test_duplicate_alert_is_removed(self):
        """
        La stessa segnalazione ricevuta due
        volte non deve duplicare le evidenze.
        """
        ml = make_ml_alert()

        result = correlate_alerts(
            [ml, ml.copy()], []
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["alert_count"], 1)

    def test_port_scan_and_ml_has_high_priority(self):
        """
        Se BR-001 e Isolation Forest segnalano
        lo stesso host e la stessa finestra,
        assegniamo priorità alta.
        """
        ml = make_ml_alert()

        behavioral = make_behavioral_alert(
            rule_id="BR-001",
            type="possible_port_scan",
            observed_value=20,
            threshold=15
        )

        result = correlate_alerts(
            [ml], [behavioral]
        )

        self.assertEqual(result[0]["priority"], "high")
        self.assertEqual(result[0]["rule_ids"], ["BR-001"])

    def test_directions_remain_separate(self):
        """
        Traffico inbound e outbound dello stesso
        dispositivo non devono essere confusi.
        """
        ml = make_ml_alert(
            traffic_direction="outbound"
        )

        behavioral = make_behavioral_alert(
            traffic_direction="inbound"
        )

        result = correlate_alerts(
            [ml], [behavioral]
        )

        self.assertEqual(len(result), 2)

    def test_empty_inputs(self):
        """
        Nessun alert significa nessun evento.
        """
        result = correlate_alerts([], [])

        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
