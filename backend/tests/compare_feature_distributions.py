
from statistics import median

from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)

from backend.app.analysis.features.connection_features import (
    extract_connection_features
)


# Le stesse quattro features utilizzate
# dal nostro modello Isolation Forest.
FEATURES = (
    "connection_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "max_unique_ports_single_dst_ip"
)


def analyze_dataset(file_path):
    """
    Legge un dataset, estrae le features
    e calcola le statistiche principali.
    """

    events, errors = parse_connection_log(file_path)

    windows = extract_connection_features(
        events,
        window_seconds=60
    )

    # Manteniamo le finestre con tutte le porte
    # disponibili, usando il criterio del modello.
    valid_windows = [
        window for window in windows
        if (
            window["connection_count"] > 0
            and window["dst_port_observed_count"]
                == window["connection_count"]
        )
    ]

    print(f"\nDATASET: {file_path}")
    print(f"Valid events: {len(events)}")
    print(f"Invalid rows: {len(errors)}")
    print(f"Total windows: {len(windows)}")
    print(f"ML-compatible windows: {len(valid_windows)}")

    # Calcoliamo minimo, mediana e massimo
    # per ciascuna delle features del modello.
    for feature in FEATURES:

        values = [
            window[feature]
            for window in valid_windows
        ]

        if not values:
            print(f"{feature}: no valid data")
            continue

        print(
            f"{feature}: "
            f"min={min(values)}, "
            f"median={median(values)}, "
            f"max={max(values)}"
        )


if __name__ == "__main__":

    # Confrontiamo il traffico reale utilizzato
    # durante il training con quello sintetico.
    analyze_dataset(
        "sample_logs/training_mfcp_conn.log"
    )

    analyze_dataset(
        "sample_logs/test_conn.log"
    )
