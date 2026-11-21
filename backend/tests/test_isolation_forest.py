
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.app.analysis.detection.isolation_forest import (
    train_isolation_forest,
    detect_ml_anomalies,
    save_model,
    load_model
)


# ---------------------------------------------------
# 1. SYNTHETIC DATA GENERATOR
# ---------------------------------------------------

def make_window(i, missing_port=False):
    """
    Genera una finestra temporale artificiale.

    I valori cambiano leggermente tra le finestre,
    simulando un traffico relativamente regolare.

    Questi dati servono soltanto per testare
    il funzionamento del nostro software.
    """

    start = datetime(
        2026, 11, 21, 10, 0,
        tzinfo=timezone.utc
    ) + timedelta(minutes=i)

    end = start + timedelta(minutes=1)

    # Creiamo valori differenti ma coerenti.
    count = 20 + (i % 11)
    unique_ips = 2 + (i % 4)
    unique_ports = 4 + (i % 6)
    max_ports = 1 + (i % 3)

    return {
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "source_type": "connection",

        "connection_count": count,

        # Se missing_port è True, simuliamo
        # una finestra con informazioni incomplete.
        "dst_port_observed_count":
            count - 1 if missing_port else count,

        "unique_dst_ips": unique_ips,
        "unique_dst_ports": unique_ports,

        "max_unique_ports_single_dst_ip":
            max_ports
    }


# ---------------------------------------------------
# 2. ISOLATION FOREST TESTS
# ---------------------------------------------------

class IsolationForestTests(unittest.TestCase):

    def setUp(self):
        """
        Prima di ogni test prepariamo 80 finestre
        temporali artificiali.
        """

        self.windows = [
            make_window(i)
            for i in range(80)
        ]

    def test_training(self):
        """
        Verifica che il modello venga addestrato
        utilizzando tutte le finestre valide.
        """

        bundle, skipped = train_isolation_forest(
            self.windows
        )

        self.assertEqual(
            bundle["training_samples"],
            80
        )

        self.assertEqual(skipped, [])

    def test_prediction(self):
        """
        Verifica che il modello riesca
        ad analizzare nuove finestre.
        """

        bundle, _ = train_isolation_forest(
            self.windows
        )

        result = detect_ml_anomalies(
            self.windows[:5],
            bundle
        )

        self.assertEqual(
            result["analyzed_windows"],
            5
        )

        self.assertEqual(
            result["skipped_windows"],
            []
        )

    def test_missing_data(self):
        """
        Una finestra priva di tutte le porte
        richieste deve essere esclusa dall'analisi.
        """

        bundle, _ = train_isolation_forest(
            self.windows
        )

        incomplete = make_window(
            100,
            missing_port=True
        )

        result = detect_ml_anomalies(
            [incomplete],
            bundle
        )

        self.assertEqual(
            result["analyzed_windows"],
            0
        )

        self.assertEqual(
            len(result["skipped_windows"]),
            1
        )

        # Un dato mancante non deve generare
        # automaticamente un'anomalia.
        self.assertEqual(result["alerts"], [])

    def test_insufficient_training_data(self):
        """
        Il modello deve rifiutare un training
        con un numero insufficiente di finestre.
        """

        with self.assertRaises(ValueError):
            train_isolation_forest(
                self.windows[:3]
            )

    def test_obvious_anomaly(self):
        """
        Simuliamo una finestra con un numero
        di connessioni e destinazioni molto
        superiore ai valori di addestramento.
        """

        bundle, _ = train_isolation_forest(
            self.windows
        )

        abnormal = make_window(150)

        abnormal.update({
            "connection_count": 1500,
            "dst_port_observed_count": 1500,
            "unique_dst_ips": 250,
            "unique_dst_ports": 300,
            "max_unique_ports_single_dst_ip": 180
        })

        result = detect_ml_anomalies(
            [abnormal],
            bundle
        )

        # Verifichiamo che il modello riconosca
        # questa osservazione come anomala.
        self.assertEqual(
            len(result["alerts"]),
            1
        )

        self.assertGreater(
            result["alerts"][0]["anomaly_score"],
            0
        )

        # L'alert deve riportare tutte le
        # quattro features utilizzate.
        self.assertEqual(
            len(result["alerts"][0]["features_used"]),
            4
        )

    def test_save_and_load_model(self):
        """
        Verifica la persistenza del modello.

        Utilizziamo una cartella temporanea,
        così il test non modifica i file reali.
        """

        bundle, _ = train_isolation_forest(
            self.windows
        )

        with tempfile.TemporaryDirectory() as tmp:

            path = Path(tmp) / "model.joblib"

            # Salviamo il modello.
            save_model(bundle, path)

            # Lo ricarichiamo dal disco.
            loaded = load_model(path)

            # Verifichiamo che possa effettuare
            # un'analisi dopo il caricamento.
            result = detect_ml_anomalies(
                [make_window(150)],
                loaded
            )

            self.assertEqual(
                result["analyzed_windows"],
                1
            )


if __name__ == "__main__":
    unittest.main()
