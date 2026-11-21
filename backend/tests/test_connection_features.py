
import unittest

from backend.app.analysis.features.connection_features import (
    extract_connection_features
)


# ---------------------------------------------------
# HELPER FUNCTION
# ---------------------------------------------------

def make_event(
    timestamp,
    dst_ip="8.8.8.8",
    dst_port=443,
    bytes_sent=100,
    bytes_received=200,
    duration=1.0
):
    """
    Crea un evento normalizzato di esempio.

    Evitiamo di ripetere ogni volta l'intero
    dizionario nei vari test.
    """

    return {
        "timestamp": timestamp,
        "source_type": "connection",
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "duration": duration
    }


class FeatureExtractionTests(unittest.TestCase):

    def test_same_window(self):
        """
        Due eventi nello stesso minuto devono
        appartenere alla stessa finestra.
        """

        events = [
            make_event(
                "2026-11-21T10:30:05+00:00"
            ),
            make_event(
                "2026-11-21T10:30:45+00:00"
            )
        ]

        result = extract_connection_features(events)

        self.assertEqual(len(result), 1)

        self.assertEqual(
            result[0]["connection_count"],
            2
        )

    def test_different_windows(self):
        """
        Un evento alle 10:31:00 appartiene
        alla finestra successiva.
        """

        events = [
            make_event(
                "2026-11-21T10:30:59+00:00"
            ),
            make_event(
                "2026-11-21T10:31:00+00:00"
            )
        ]

        result = extract_connection_features(events)

        self.assertEqual(len(result), 2)

    def test_unique_destinations(self):
        """
        Gli IP duplicati devono essere
        conteggiati una sola volta.
        """

        events = [
            make_event(
                "2026-11-21T10:30:05+00:00",
                dst_ip="8.8.8.8",
                dst_port=53
            ),
            make_event(
                "2026-11-21T10:30:20+00:00",
                dst_ip="8.8.8.8",
                dst_port=443
            ),
            make_event(
                "2026-11-21T10:30:40+00:00",
                dst_ip="1.1.1.1",
                dst_port=443
            )
        ]

        result = extract_connection_features(events)

        self.assertEqual(
            result[0]["unique_dst_ips"],
            2
        )

        self.assertEqual(
            result[0]["unique_dst_ports"],
            2
        )

    def test_missing_bytes(self):
        """
        Se i byte non sono disponibili,
        il risultato deve essere None.
        """

        events = [
            make_event(
                "2026-11-21T10:30:05+00:00",
                bytes_sent=None,
                bytes_received=None
            )
        ]

        result = extract_connection_features(events)

        self.assertIsNone(
            result[0]["total_bytes_sent"]
        )

        self.assertIsNone(
            result[0]["total_bytes_received"]
        )

        self.assertEqual(
            result[0]["bytes_sent_observed_count"],
            0
        )

    def test_partial_bytes(self):
        """
        Verifica che un conteggio parziale
        sia distinto da un conteggio completo.
        """

        events = [
            make_event(
                "2026-11-21T10:30:05+00:00",
                bytes_sent=100
            ),
            make_event(
                "2026-11-21T10:30:15+00:00",
                bytes_sent=None
            )
        ]

        result = extract_connection_features(events)

        self.assertEqual(
            result[0]["total_bytes_sent"],
            100
        )

        self.assertEqual(
            result[0]["bytes_sent_observed_count"],
            1
        )

        self.assertEqual(
            result[0]["connection_count"],
            2
        )

    def test_mean_duration(self):
        """
        Verifica il calcolo della durata media.
        """

        events = [
            make_event(
                "2026-11-21T10:30:05+00:00",
                duration=2.0
            ),
            make_event(
                "2026-11-21T10:30:20+00:00",
                duration=4.0
            )
        ]

        result = extract_connection_features(events)

        self.assertEqual(
            result[0]["mean_duration"],
            3.0
        )

    def test_empty_input(self):
        """
        Nessun evento deve produrre
        una lista vuota di finestre.
        """

        result = extract_connection_features([])

        self.assertEqual(result, [])

    def test_missing_timezone(self):
        """
        Un timestamp senza timezone
        deve essere rifiutato.
        """

        events = [
            make_event(
                "2026-11-21T10:30:05"
            )
        ]

        with self.assertRaises(ValueError):
            extract_connection_features(events)


if __name__ == "__main__":
    unittest.main()
