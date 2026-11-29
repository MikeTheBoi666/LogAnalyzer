
import argparse
import json

from pathlib import Path

from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)

from backend.app.analysis.analysis_service import (
    analyze_network_log
)

from backend.app.analysis.detection.hybrid import (
    correlate_alerts
)

from backend.app.analysis.features.network_features import (
    extract_network_and_host_features
)

from backend.app.analysis.detection.behavioral import (
    detect_behavioral_anomalies
)

from backend.app.analysis.detection.isolation_forest import (
    train_isolation_forest,
    detect_ml_anomalies,
    save_model,
    load_model
)


def main():

    # Permette di scegliere operazione, file
    # e livello di analisi dal terminale.
    parser = argparse.ArgumentParser(
        description="Network Log Analyzer Pipeline"
    )

    parser.add_argument(
        "mode",
        choices=("train", "detect")
    )

    parser.add_argument(
        "log_file",
        type=Path
    )

    # La subnet va indicata esplicitamente.
    # --subnet può essere ripetuto per monitorare
    # più intervalli IP autorizzati.
    parser.add_argument(
        "--subnet",
        action="append",
        required=True
    )

    parser.add_argument(
        "--scope",

        # I primi due valori servono anche
        # per addestrare i modelli separatamente.
        #
        # "both" serve esclusivamente
        # per eseguire la detection combinata.
        choices=("network", "host-outbound", "both"),

        default="host-outbound"
    )

    args = parser.parse_args()

    
    # ------------------------------------------------
    # COMBINED DETECTION MODE
    # ------------------------------------------------
    #
    # Intercettiamo --scope both prima della
    # vecchia pipeline, così non ripetiamo
    # inutilmente il parsing e la Feature Extraction.

    if args.scope == "both":

        # Il training dei due modelli deve restare
        # separato perché le distribuzioni
        # delle features sono differenti.
        if args.mode != "detect":
            parser.error(
                "--scope both is available "
                "only in detect mode"
            )

        # Richiamiamo il nuovo servizio.
        result = analyze_network_log(
            file_path=args.log_file,
            local_subnets=args.subnet
        )

        # Mostriamo le statistiche generali.
        print("\n--- COMBINED DETECTION SUMMARY ---")

        print(json.dumps(
            result["summary"],
            indent=2
        ))

        # Mostriamo le statistiche separate
        # di ciascun modello Isolation Forest.
        print("\n--- ML MODEL STATISTICS ---")

        print(json.dumps(
            result["ml_statistics"],
            indent=2
        ))

        # Per evitare stampe molto lunghe,
        # visualizziamo soltanto cinque eventi.
        print("\n--- HYBRID EVENTS (FIRST 5) ---")

        print(json.dumps(
            result["alerts"][:5],
            indent=2
        ))

        # Evitiamo di eseguire anche il ramo
        # precedente di training/detection.
        return


    # STEP 1: Parsing e normalizzazione.
    events, errors = parse_connection_log(
        args.log_file
    )

    # STEP 2: Aggregazione per rete e per host.
    network_windows, host_windows = (
        extract_network_and_host_features(
            events,
            local_subnets=args.subnet,
            window_seconds=60
        )
    )

    # STEP 3: Selezione delle finestre ML.
    #
    # Le finestre di rete e quelle dei singoli
    # dispositivi non devono essere mescolate.
    if args.scope == "network":

        selected_windows = network_windows

    else:

        # Il modello host-level iniziale viene
        # addestrato soltanto sul traffico outbound.
        #
        # Le connessioni inbound restano comunque
        # disponibili per le regole comportamentali.
        selected_windows = [
            window for window in host_windows
            if window["traffic_direction"] == "outbound"
        ]

    # Utilizziamo file separati per i due modelli.
    model_name = args.scope.replace("-", "_")

    model_path = Path(
        f"backend/models/{model_name}_iforest.joblib"
    )

    print(f"Valid events: {len(events)}")
    print(f"Invalid rows: {len(errors)}")
    print(f"Network windows: {len(network_windows)}")
    print(f"Host windows: {len(host_windows)}")
    print(f"Selected ML windows: {len(selected_windows)}")

    if args.mode == "train":

        # STEP 4A: Addestramento.
        #
        # I dati devono rappresentare il livello
        # scelto e un traffico di riferimento
        # prevalentemente benigno.
        bundle, skipped = train_isolation_forest(
            selected_windows
        )

        # Salviamo anche il tipo di analisi
        # per impedire l'uso del modello sbagliato.
        bundle["analysis_scope"] = args.scope

        save_model(
            bundle,
            model_path
        )

        print(f"Model saved: {model_path}")
        print(f"Training windows: {bundle['training_samples']}")
        print(f"Skipped windows: {len(skipped)}")

    else:

        # STEP 4B: Caricamento del modello.
        bundle = load_model(model_path)

        # Controlliamo che il modello sia stato
        # addestrato sullo stesso tipo di finestre.
        if bundle.get("analysis_scope") != args.scope:
            raise ValueError(
                "Model analysis scope does not match"
            )

        # STEP 5: Machine Learning detection.
        ml_result = detect_ml_anomalies(
            selected_windows,
            bundle
        )

        # STEP 6: Behavioral Detection.
        #
        # Eseguiamo le regole su entrambi i livelli.
        behavioral_alerts = detect_behavioral_anomalies(
            network_windows
        )

        behavioral_alerts += detect_behavioral_anomalies(
            host_windows
        )

        # STEP 7 - HYBRID DETECTION
        #
        # Combiniamo gli alert di Isolation Forest
        # e quelli delle Behavioral Rules.
        #
        # Gli alert relativi allo stesso host,
        # direzione e finestra temporale vengono
        # restituiti come un solo evento.

        hybrid_events = correlate_alerts(
            ml_alerts=ml_result["alerts"],
            behavioral_alerts=behavioral_alerts
        )

        print("\n--- DETECTION RESULTS ---")

        print(
            "ML alerts:",
            len(ml_result["alerts"])
        )

        print(
            "Behavioral alerts:",
            len(behavioral_alerts)
        )

        print(
            "Skipped ML windows:",
            len(ml_result["skipped_windows"])
        )

        # Mostriamo i primi cinque alert
        # per evitare output troppo lunghi.
        print("\n--- ML ALERTS ---")

        print(json.dumps(
            ml_result["alerts"][:5],
            indent=2
        ))

        print("\n--- BEHAVIORAL ALERTS ---")

        print(json.dumps(
            behavioral_alerts[:5],
            indent=2
        ))

        print(
            "Hybrid events:",
            len(hybrid_events)
        )

        print(
            "Correlated alert references:",
            sum(
                event["alert_count"]
                for event in hybrid_events
            )
        )

        print("\n--- HYBRID EVENTS ---")

        # Stampiamo i primi cinque eventi
        # mantenendo le evidenze originali.
        print(json.dumps(
            hybrid_events[:5],
            indent=2
        ))


if __name__ == "__main__":
    main()
