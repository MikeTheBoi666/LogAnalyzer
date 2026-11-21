
import unittest

from backend.app.analysis.detection.behavioral import (
    detect_behavioral_anomalies
)


# ---------------------------------------------------
# TEST DATA GENERATOR
# ---------------------------------------------------

def make_window(
    connection_count=5,
    max_ports=2,
    target="192.0.2.1",
    unique_ports=2
):
    """
    Crea una finestra temporale di esempio.

    È utile per testare il Detection Engine
    senza dover leggere ogni volta conn.log.

    I dati sono simulati, ma rispettano lo
    schema prodotto dalla Feature Extraction.
    """

    return {
        "window_start":
            "2026-11-21T10:30:00+00:00",

        "window_end":
            "2026-11-21T10:31:00+00:00",

        "source_type": "connection",

        "connection_count": connection_count,

        "unique_dst_ports": unique_ports,

        "max_unique_ports_single_dst_ip": max_ports,

        "max_ports_dst_ip": target
    }


# ---------------------------------------------------
# BEHAVIORAL DETECTION TESTS
# ---------------------------------------------------

class BehavioralTests(unittest.TestCase):

    def test_normal_window(self):
        """
        Un numero ridotto di connessioni e
        porte differenti non deve produrre alert.
        """

        window = make_window()

        alerts = detect_behavioral_anomalies(
            [window]
        )

        self.assertEqual(alerts, [])

    def test_port_scan(self):
        """
        Venti porte differenti sullo stesso IP
        devono attivare BR-001.
        """

        window = make_window(
            connection_count=25,
            max_ports=20
        )

        alerts = detect_behavioral_anomalies(
            [window]
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "possible_port_scan"
        )

        self.assertEqual(
            alerts[0]["target_ip"],
            "192.0.2.1"
        )

    def test_ports_across_different_ips(self):
        """
        Trenta porte differenti distribuite
        tra molti IP non devono essere interpretate
        automaticamente come port scanning.

        Qui ogni singolo IP ha una sola porta.
        """

        window = make_window(
            connection_count=30,
            max_ports=1,
            unique_ports=30
        )

        alerts = detect_behavioral_anomalies(
            [window]
        )

        self.assertEqual(alerts, [])

    def test_high_connection_volume(self):
        """
        Centoventi connessioni devono attivare
        la regola BR-002.
        """

        window = make_window(
            connection_count=120,
            max_ports=3
        )

        alerts = detect_behavioral_anomalies(
            [window]
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "high_connection_volume"
        )

    def test_both_rules(self):
        """
        Una singola finestra può attivare
        più di una regola contemporaneamente.
        """

        window = make_window(
            connection_count=150,
            max_ports=25
        )

        alerts = detect_behavioral_anomalies(
            [window]
        )

        self.assertEqual(len(alerts), 2)

    def test_custom_threshold(self):
        """
        Verifica che possiamo modificare le soglie
        senza cambiare il codice delle regole.
        """

        window = make_window(
            connection_count=6,
            max_ports=5
        )

        alerts = detect_behavioral_anomalies(
            [window],
            thresholds={
                "multiport_unique_ports": 5
            }
        )

        self.assertEqual(len(alerts), 1)

    def test_invalid_threshold(self):
        """
        Una soglia uguale a zero deve essere
        rifiutata dal sistema.
        """

        with self.assertRaises(ValueError):

            detect_behavioral_anomalies(
                [],
                thresholds={
                    "multiport_unique_ports": 0
                }
            )

    def test_missing_feature(self):
        """
        Verifica che una finestra priva di un
        campo richiesto generi un errore chiaro.
        """

        window = make_window()

        del window["max_ports_dst_ip"]

        with self.assertRaises(ValueError):

            detect_behavioral_anomalies(
                [window]
            )

    def test_empty_windows(self):
        """
        Nessuna finestra deve produrre
        una lista vuota di alert.
        """

        alerts = detect_behavioral_anomalies([])

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
