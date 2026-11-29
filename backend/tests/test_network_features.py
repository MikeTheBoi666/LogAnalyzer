
import unittest

from backend.app.analysis.features.network_features import (
    extract_network_and_host_features
)

from backend.app.analysis.detection.behavioral import (
    detect_behavioral_anomalies
)


def make_event(src_ip, dst_ip, dst_port=443):
    """
    Crea un evento di connessione normalizzato.
    """

    return {
        "timestamp": "2026-11-27T10:30:15+00:00",
        "source_type": "connection",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "duration": 1.0,
        "bytes_sent": 100,
        "bytes_received": 200
    }


class NetworkFeatureTests(unittest.TestCase):

    def test_network_and_host_aggregation(self):
        """
        Una connessione tra due dispositivi locali
        deve essere contata una sola volta
        nella rete e una volta per ciascun host.
        """

        events = [
            # Comunicazione interna alla rete.
            make_event("192.0.2.10", "192.0.2.20"),

            # Comunicazione verso Internet.
            make_event("192.0.2.10", "8.8.8.8"),

            # Comunicazione in ingresso.
            make_event("203.0.113.10", "192.0.2.20"),

            # Non coinvolge la rete monitorata.
            make_event("203.0.113.10", "203.0.113.20")
        ]

        network, hosts = extract_network_and_host_features(
            events,
            local_subnets=["192.0.2.0/24"]
        )

        # Tre connessioni coinvolgono la rete.
        self.assertEqual(
            network[0]["connection_count"],
            3
        )

        # Recuperiamo le finestre dell'host .10
        # relative al traffico in uscita.
        outbound = [
            w for w in hosts
            if w["host_ip"] == "192.0.2.10"
            and w["traffic_direction"] == "outbound"
        ]

        self.assertEqual(
            outbound[0]["connection_count"],
            2
        )

        # L'host .20 riceve due connessioni.
        inbound = [
            w for w in hosts
            if w["host_ip"] == "192.0.2.20"
            and w["traffic_direction"] == "inbound"
        ]

        self.assertEqual(
            inbound[0]["connection_count"],
            2
        )

    def test_inbound_port_scan(self):
        """
        Una sorgente esterna contatta 16 porte
        differenti dello stesso host locale.
        Deve essere generato un alert BR-001.
        """

        events = [
            make_event(
                "203.0.113.50",
                "192.0.2.20",
                dst_port=20 + i
            )
            for i in range(16)
        ]

        network, hosts = extract_network_and_host_features(
            events,
            local_subnets=["192.0.2.0/24"]
        )

        alerts = detect_behavioral_anomalies(
            hosts
        )

        # Selezioniamo gli alert di port scanning.
        scans = [
            a for a in alerts
            if a["rule_id"] == "BR-001"
        ]

        self.assertEqual(len(scans), 1)

        self.assertEqual(
            scans[0]["source_ip"],
            "203.0.113.50"
        )

        self.assertEqual(
            scans[0]["target_ip"],
            "192.0.2.20"
        )


if __name__ == "__main__":
    unittest.main()
