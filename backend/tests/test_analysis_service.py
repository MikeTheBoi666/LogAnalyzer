
"""
Tests for the Unified Analysis Service.

Verifichiamo:
1. Esecuzione dei due modelli.
2. Selezione corretta delle finestre.
3. Correlazione degli alert.
4. Controllo dei modelli mancanti.
5. Controllo del profilo del modello.
6. Gestione delle subnet senza traffico.
"""

import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from backend.app.analysis.analysis_service import (
    analyze_network_log
)


def make_window(scope, host_ip, direction):
    """
    Crea una finestra con i metadati necessari
    per distinguere host e rete.
    """

    return {
        "analysis_scope": scope,
        "host_ip": host_ip,
        "traffic_direction": direction,

        "window_start": "2026-11-29T15:35:00+00:00",
        "window_end": "2026-11-29T15:36:00+00:00",

        "connection_count": 20,
        "dst_port_observed_count": 20,

        "unique_dst_ips": 5,
        "unique_dst_ports": 3,
        "max_unique_ports_single_dst_ip": 1,
    }


class AnalysisServiceTests(unittest.TestCase):

    def setUp(self):

        # Isola i test v1 dalla configurazione runtime.
        env_patch = patch.dict(
            "os.environ",
            {
                "LOG_ANALYZER_ML_MODE": "v1",
                "LOG_ANALYZER_BR004": "0"
            }
        )

        env_patch.start()
        self.addCleanup(env_patch.stop)

        # Creiamo una directory temporanea.
        #
        # I test non devono modificare i veri
        # modelli addestrati del progetto.
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        # File fittizio, perché il parser
        # verrà sostituito con un mock.
        self.log_path = self.root / "test_conn.log"
        self.log_path.write_text(
            "test", encoding="utf-8"
        )

        # Creiamo i percorsi dei modelli.
        self.model_dir = self.root / "models"
        self.model_dir.mkdir()

        # Questi file sono soltanto segnaposto.
        # Non verranno caricati da joblib.
        for name in (
            "host_outbound_iforest.joblib",
            "network_iforest.joblib"
        ):
            (self.model_dir / name).touch()

        # Una finestra globale della rete.
        self.network_window = make_window(
            "network", None, "both"
        )

        # Due finestre dello stesso host.
        self.outbound_window = make_window(
            "host", "192.168.1.2", "outbound"
        )

        self.inbound_window = make_window(
            "host", "192.168.1.2", "inbound"
        )

        self.network_windows = [
            self.network_window
        ]

        self.host_windows = [
            self.outbound_window,
            self.inbound_window
        ]

    def fake_load_model(self, path):
        """
        Simula il caricamento di un modello,
        restituendo il suo profilo.
        """

        if Path(path).name == "network_iforest.joblib":
            return {"analysis_scope": "network"}

        return {"analysis_scope": "host-outbound"}

    def fake_ml_detection(self, windows, bundle):
        """
        Simula una predizione ML.

        Controlliamo esplicitamente che:
        - il modello host riceva solo outbound;
        - il modello network riceva solo network.
        """

        profile = bundle["analysis_scope"]

        if profile == "host-outbound":
            self.assertEqual(
                windows,
                [self.outbound_window]
            )

        elif profile == "network":
            self.assertEqual(
                windows,
                [self.network_window]
            )

        else:
            self.fail("Unknown model profile")

        window = windows[0]

        alert = {
            "type": "statistical_anomaly",
            "detection_method": "isolation_forest",

            "analysis_scope": window["analysis_scope"],
            "host_ip": window["host_ip"],
            "traffic_direction": window["traffic_direction"],

            "window_start": window["window_start"],
            "window_end": window["window_end"],

            "anomaly_score": 0.12,
        }

        return {
            "alerts": [alert],
            "analyzed_windows": len(windows),
            "skipped_windows": [],
        }

    def fake_behavioral_detection(self, windows):
        """
        Simula una regola BR-002 che segnala
        la stessa finestra del modello host-level.
        """

        if windows != self.host_windows:
            return []

        return [{
            "type": "high_connection_volume",
            "detection_method": "behavioral_rule",
            "rule_id": "BR-002",

            "analysis_scope": "host",
            "host_ip": "192.168.1.2",
            "traffic_direction": "outbound",

            "window_start": (
                self.outbound_window["window_start"]
            ),
            "window_end": (
                self.outbound_window["window_end"]
            ),

            "observed_value": 120,
            "threshold": 100,
        }]

    def test_both_models_and_hybrid_correlation(self):
        """
        Due alert ML e un alert comportamentale
        devono produrre due eventi correlati:
        - uno host-level con due evidenze;
        - uno network-level con una evidenza.
        """

        with (
            patch(
                "backend.app.analysis.analysis_service."
                "parse_connection_log",
                return_value=([{"event": 1}], [])
            ),
            patch(
                "backend.app.analysis.analysis_service."
                "extract_network_and_host_features",
                return_value=(
                    self.network_windows,
                    self.host_windows
                )
            ),
            patch(
                "backend.app.analysis.detection.strategies."
                "load_model",
                side_effect=self.fake_load_model
            ) as model_loader,
            patch(
                "backend.app.analysis.detection.strategies."
                "detect_ml_anomalies",
                side_effect=self.fake_ml_detection
            ) as ml_detector,
            patch(
                "backend.app.analysis.detection.strategies."
                "detect_behavioral_anomalies",
                side_effect=self.fake_behavioral_detection
            ),
        ):

            result = analyze_network_log(
                file_path=self.log_path,
                local_subnets=["192.168.1.0/24"],
                model_dir=self.model_dir
            )

        # Entrambi i modelli devono essere caricati.
        self.assertEqual(
            model_loader.call_count, 2
        )

        # Entrambi devono effettuare una predizione.
        self.assertEqual(
            ml_detector.call_count, 2
        )

        # Due alert ML + uno comportamentale.
        self.assertEqual(
            result["summary"]["ml_alerts"], 2
        )

        self.assertEqual(
            result["summary"]["behavioral_alerts"], 1
        )

        # L'Hybrid Engine correla le evidenze
        # relative allo stesso host e minuto.
        self.assertEqual(
            result["summary"]["hybrid_events"], 2
        )

        self.assertEqual(
            result["summary"][
                "correlated_alert_references"
            ], 3
        )

        # Verifichiamo separatamente i due scope.
        events_by_scope = {
            event["analysis_scope"]: event
            for event in result["alerts"]
        }

        self.assertEqual(
            events_by_scope["host"]["alert_count"], 2
        )

        self.assertEqual(
            events_by_scope["network"]["alert_count"], 1
        )

        # Il risultato deve essere serializzabile
        # per la futura integrazione FastAPI.
        json.dumps(result)

    def test_missing_model_is_reported(self):
        """
        Se manca un modello, l'analisi deve
        interrompersi con un errore esplicito.
        """

        # Eliminiamo il segnaposto network-level.
        (
            self.model_dir / "network_iforest.joblib"
        ).unlink()

        with (
            patch(
                "backend.app.analysis.analysis_service."
                "parse_connection_log",
                return_value=([{"event": 1}], [])
            ),
            patch(
                "backend.app.analysis.analysis_service."
                "extract_network_and_host_features",
                return_value=(
                    self.network_windows,
                    self.host_windows
                )
            ),
            patch(
                "backend.app.analysis.detection.strategies."
                "load_model",
                side_effect=self.fake_load_model
            ),
            patch(
                "backend.app.analysis.detection.strategies."
                "detect_ml_anomalies",
                side_effect=self.fake_ml_detection
            ),
        ):

            with self.assertRaises(FileNotFoundError):
                analyze_network_log(
                    self.log_path,
                    ["192.168.1.0/24"],
                    self.model_dir
                )

    def test_wrong_model_scope_is_rejected(self):
        """
        Un modello network non deve poter essere
        utilizzato al posto di quello host-level.
        """

        with (
            patch(
                "backend.app.analysis.analysis_service."
                "parse_connection_log",
                return_value=([{"event": 1}], [])
            ),
            patch(
                "backend.app.analysis.analysis_service."
                "extract_network_and_host_features",
                return_value=(
                    self.network_windows,
                    self.host_windows
                )
            ),
            patch(
                "backend.app.analysis.detection.strategies."
                "load_model",
                return_value={"analysis_scope": "network"}
            ),
        ):

            with self.assertRaises(ValueError):
                analyze_network_log(
                    self.log_path,
                    ["192.168.1.0/24"],
                    self.model_dir
                )

    def test_no_matching_network_traffic(self):
        """
        Una subnet senza connessioni osservate
        deve generare un errore comprensibile.
        """

        with (
            patch(
                "backend.app.analysis.analysis_service."
                "parse_connection_log",
                return_value=([{"event": 1}], [])
            ),
            patch(
                "backend.app.analysis.analysis_service."
                "extract_network_and_host_features",
                return_value=([], [])
            ),
        ):

            with self.assertRaises(ValueError):
                analyze_network_log(
                    self.log_path,
                    ["10.0.0.0/24"],
                    self.model_dir
                )


if __name__ == "__main__":
    unittest.main()
