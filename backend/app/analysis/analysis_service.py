
"""
Unified Network Analysis Service.

Esegue in un'unica operazione:
1. Parsing dei log Zeek.
2. Feature Extraction network-level e host-level.
3. Isolation Forest con due modelli separati.
4. Behavioral Detection.
5. Correlazione degli alert tramite Hybrid Detection.

Il modulo non dipende da FastAPI e non stampa
risultati: restituisce un dizionario Python.
"""

from pathlib import Path
import os

from backend.app.analysis.detection.isolation_forest_v3 import (
    load_calibration, load_calibrated_model, detect_v3_anomalies
)
from backend.app.analysis.detection.experimental_rules import detect_br004

from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)

from backend.app.analysis.features.network_features import (
    extract_network_and_host_features
)

from backend.app.analysis.detection.isolation_forest import (
    load_model,
    detect_ml_anomalies
)

from backend.app.analysis.detection.behavioral import (
    detect_behavioral_anomalies
)

from backend.app.analysis.detection.hybrid import (
    correlate_alerts
)


def analyze_network_log(
    file_path,
    local_subnets,
    model_dir="backend/models",
    *,
    ml_mode=None,
    enable_br004=None
):
    """
    Analizza un conn.log utilizzando entrambi i modelli ML.

    Parameters
    ----------
    file_path:
        Percorso del file Zeek in formato JSON Lines.

    local_subnets:
        Lista delle subnet locali monitorate,
        per esempio ["192.168.1.0/24"].

    model_dir:
        Cartella contenente i due modelli joblib.

    Returns
    -------
    dict:
        Riepilogo dell'analisi e lista degli
        eventi correlati, serializzabili in JSON.
    """

    log_path = Path(file_path)
    models_path = Path(model_dir)

    # Opt-in: preserve the existing API and default model selection.
    if ml_mode is None:
        ml_mode = os.getenv("LOG_ANALYZER_ML_MODE", "v1")
    if ml_mode not in ("v1", "v3"):
        raise ValueError("LOG_ANALYZER_ML_MODE must be v1 or v3")
    if enable_br004 is None:
        setting = os.getenv("LOG_ANALYZER_BR004", "0")
        if setting not in ("0", "1"):
            raise ValueError("LOG_ANALYZER_BR004 must be 0 or 1")
        enable_br004 = setting == "1"
    if type(enable_br004) is not bool:
        raise ValueError("enable_br004 must be a boolean")

    # Verifichiamo che il file sia disponibile.
    if not log_path.is_file():
        raise FileNotFoundError(
            f"Log file not found: {log_path}"
        )

    # Per distinguere host locali ed esterni
    # dobbiamo conoscere almeno una subnet.
    if not local_subnets:
        raise ValueError(
            "At least one local subnet is required"
        )

    # ------------------------------------------------
    # STEP 1 - PARSING
    # ------------------------------------------------

    # Il parser restituisce gli eventi normalizzati
    # e le righe che non ha potuto interpretare.
    events, errors = parse_connection_log(log_path)

    # ------------------------------------------------
    # STEP 2 - FEATURE EXTRACTION
    # ------------------------------------------------

    network_windows, host_windows = (
        extract_network_and_host_features(
            events,
            local_subnets=local_subnets,
            window_seconds=60
        )
    )

    # Se nessuna connessione coinvolge le subnet,
    # interrompiamo l'analisi con un errore chiaro.
    if not network_windows:
        raise ValueError(
            "No traffic found for the selected subnets"
        )

    # Il modello host-level che abbiamo addestrato
    # utilizza soltanto finestre outbound.
    #
    # Le finestre inbound restano disponibili
    # per le Behavioral Rules.
    host_outbound_windows = [
        window
        for window in host_windows
        if window["traffic_direction"] == "outbound"
    ]

    # ------------------------------------------------
    # STEP 3 - CONFIGURAZIONE DEI DUE MODELLI
    # ------------------------------------------------

    # Ogni modello riceve esclusivamente finestre
    # del tipo utilizzato durante il training.
    #
    # Non mischiamo le distribuzioni host-level
    # e network-level.
    model_profiles = (
        (
            "host-outbound",
            host_outbound_windows,
            models_path / "host_outbound_iforest.joblib"
        ),
        (
            "network",
            network_windows,
            models_path / "network_iforest.joblib"
        ),
    )

    all_ml_alerts = []

    # Conserviamo separatamente le statistiche
    # di esecuzione di ciascun modello.
    ml_statistics = {}

    # ------------------------------------------------
    # STEP 4 - MACHINE LEARNING DETECTION
    # ------------------------------------------------

    calibration = load_calibration(models_path) if ml_mode == "v3" else None

    for profile, windows, model_path in model_profiles:

        if ml_mode == "v3":
            # Caricamento dei due artefatti selezionati, anche se un profilo è vuoto.
            # Nessun fallback silenzioso: un errore di configurazione deve emergere.
            bundle, threshold, digest, version = load_calibrated_model(
                models_path, profile, calibration
            )
            result = detect_v3_anomalies(windows, bundle, threshold, digest, version)
        else:
            # Impediamo che un modello mancante
            # venga ignorato silenziosamente.
            if not model_path.is_file():
                raise FileNotFoundError(
                    f"Required model not found: {model_path}"
                )

            # Carichiamo esclusivamente modelli
            # prodotti e considerati attendibili.
            # joblib non va utilizzato con file
            # provenienti da sorgenti sconosciute.
            bundle = load_model(model_path)

            # Controlliamo che il modello sia stato
            # addestrato per il profilo richiesto.
            #
            # Questa proprietà era stata aggiunta
            # durante il training in network_pipeline.py.
            if bundle.get("analysis_scope") != profile:
                raise ValueError(
                    f"Wrong model scope for {model_path}: "
                    f"expected {profile}"
                )

            if windows:

                # Utilizziamo il detector già sviluppato.
                # Non riaddestriamo il modello.
                result = detect_ml_anomalies(
                    windows,
                    bundle
                )

            else:

                # Se il profilo non presenta finestre,
                # restituiamo un risultato vuoto.
                #
                # Evitiamo di richiamare scikit-learn
                # con una matrice di input vuota.
                result = {
                    "alerts": [],
                    "analyzed_windows": 0,
                    "skipped_windows": []
                }

        # Uniamo gli alert ML dei due modelli.
        #
        # Gli alert mantengono analysis_scope,
        # host_ip e traffic_direction.
        all_ml_alerts.extend(
            result["alerts"]
        )

        # Registriamo i risultati per profilo,
        # utili durante debugging e valutazione.
        ml_statistics[profile] = {
            "input_windows": len(windows),
            "analyzed_windows": result["analyzed_windows"],
            "skipped_windows": len(
                result["skipped_windows"]
            ),
            "alerts": len(result["alerts"]),
        }

    # ------------------------------------------------
    # STEP 5 - BEHAVIORAL DETECTION
    # ------------------------------------------------

    # Le regole vengono applicate alle finestre
    # globali e a tutte quelle host-level,
    # comprese le finestre inbound.
    network_behavioral_alerts = (
        detect_behavioral_anomalies(
            network_windows
        )
    )

    host_behavioral_alerts = (
        detect_behavioral_anomalies(
            host_windows
        )
    )

    all_behavioral_alerts = (
        network_behavioral_alerts
        + host_behavioral_alerts
    )

    # BR-004 resta sperimentale; stessa logica e profili della valutazione offline.
    if enable_br004:
        all_behavioral_alerts.extend(detect_br004(network_windows + host_outbound_windows))

    # ------------------------------------------------
    # STEP 6 - HYBRID DETECTION
    # ------------------------------------------------

    # Il modulo hybrid.py correla gli alert
    # secondo:
    # - analysis_scope
    # - host_ip
    # - traffic_direction
    # - window_start
    # - window_end
    #
    # Gli alert ML host e network rimangono
    # distinti perché hanno scope differenti.
    hybrid_events = correlate_alerts(
        ml_alerts=all_ml_alerts,
        behavioral_alerts=all_behavioral_alerts
    )

    # ------------------------------------------------
    # STEP 7 - RISULTATO FINALE
    # ------------------------------------------------

    # Riepilogo utilizzabile nei test
    # e successivamente nella dashboard.
    summary = {
        "valid_events": len(events),
        "invalid_rows": len(errors),

        "network_windows": len(network_windows),
        "host_windows": len(host_windows),

        "host_outbound_windows": len(
            host_outbound_windows
        ),

        "ml_alerts": len(all_ml_alerts),
        "behavioral_alerts": len(
            all_behavioral_alerts
        ),

        "hybrid_events": len(hybrid_events),

        # Numero di alert originali conservati
        # all'interno degli eventi correlati.
        "correlated_alert_references": sum(
            event["alert_count"]
            for event in hybrid_events
        ),
    }

    return {
        "status": "completed",
        "summary": summary,

        # Statistiche distinte per i due modelli.
        "ml_statistics": ml_statistics,

        # Lista completa degli eventi ibridi,
        # comprese le evidenze originali.
        "alerts": hybrid_events,
    }
