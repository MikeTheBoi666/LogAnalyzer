
import json

from pathlib import Path

from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)

from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)

from backend.app.analysis.features.connection_features import (
    extract_connection_features
)

from backend.app.analysis.detection.isolation_forest import (
    load_model,
    detect_ml_anomalies
)


def main():

    # Percorsi dei file di test e delle etichette.
    log_path = Path("sample_logs/test_conn.log")
    labels_path = Path("sample_logs/test_conn_labels.json")

    # Carichiamo i dati utilizzati per il test.
    events, errors = parse_connection_log(log_path)
    windows = extract_connection_features(events)

    # Carichiamo il modello già addestrato.
    # NON eseguiamo un nuovo training sui dati di test.
    bundle = load_model()

    # Applichiamo Isolation Forest.
    result = detect_ml_anomalies(windows, bundle)

    # Leggiamo le etichette delle anomalie sintetiche.
    with open(labels_path, encoding="utf-8") as file:
        labels = json.load(file)

    # Associa ogni finestra alla sua etichetta:
    # 1 = anomalia sintetica
    # 0 = traffico sintetico normale
    true_labels = {
        item["window_start"]: int(
            item["label"] == "synthetic_anomaly"
        )
        for item in labels["windows_detail"]
    }

    # Recuperiamo gli intervalli segnalati dal modello.
    predicted_alerts = {
        alert["window_start"]
        for alert in result["alerts"]
    }

    # Se qualche finestra fosse stata scartata,
    # non la includiamo nella valutazione.
    skipped_indices = {
        item["index"]
        for item in result["skipped_windows"]
    }

    y_true = []
    y_pred = []

    for index, window in enumerate(windows):

        if index in skipped_indices:
            continue

        start = window["window_start"]

        # Etichetta reale del dataset sintetico.
        y_true.append(true_labels[start])

        # Previsione effettuata da Isolation Forest.
        y_pred.append(
            int(start in predicted_alerts)
        )

    # La confusion matrix restituisce:
    # TN = normali riconosciute correttamente
    # FP = normali segnalate come anomalie
    # FN = anomalie non rilevate
    # TP = anomalie rilevate correttamente
    tn, fp, fn, tp = confusion_matrix(
        y_true, y_pred, labels=[0, 1]
    ).ravel()

    print("\n--- ISOLATION FOREST EVALUATION ---")
    print(f"Evaluated windows: {len(y_true)}")
    print(f"True Positives: {tp}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print(f"True Negatives: {tn}")

    print(
        "Precision:",
        round(precision_score(
            y_true, y_pred, zero_division=0
        ), 4)
    )

    print(
        "Recall:",
        round(recall_score(
            y_true, y_pred, zero_division=0
        ), 4)
    )

    print(
        "F1-score:",
        round(f1_score(
            y_true, y_pred, zero_division=0
        ), 4)
    )


if __name__ == "__main__":
    main()
