
"""
Isolation Forest Detection Engine.

Questo modulo implementa il rilevamento statistico
di anomalie nelle finestre di connessione di 60 secondi.
"""

import argparse
import json
import math

from datetime import datetime, timezone
from pathlib import Path

import joblib
import sklearn

from sklearn.ensemble import IsolationForest

from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)

from backend.app.analysis.features.connection_features import (
    extract_connection_features
)


# ---------------------------------------------------
# 1. MODEL CONFIGURATION
# ---------------------------------------------------

# Le features devono essere sempre nello stesso ordine.
#
# Isolation Forest riceve una matrice di numeri,
# senza conoscere il significato dei singoli campi.
#
# Pertanto è fondamentale usare lo stesso ordine
# sia durante l'addestramento sia durante l'analisi.

FEATURE_NAMES = (
    "connection_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "max_unique_ports_single_dst_ip",
)

# Identificativo dello schema del modello.
# Cambierà se modificheremo le features utilizzate.
MODEL_VERSION = "iforest-connections-v1"

# Numero minimo iniziale di finestre per procedere
# con l'addestramento.
#
# È un controllo tecnico, non una garanzia
# di qualità statistica del modello.
MIN_TRAIN_WINDOWS = 30

# Il modello addestrato verrà conservato
# in questa cartella del progetto.
DEFAULT_MODEL_PATH = Path(
    "backend/models/isolation_forest.joblib"
)


# ---------------------------------------------------
# 2. FEATURE VECTOR CREATION
# ---------------------------------------------------

def _to_feature_vector(window):
    """
    Converte una finestra in un vettore numerico.

    Esempio:
        [20, 3, 8, 5]

    Se i dati non sono sufficienti, genera
    ValueError invece di inventare valori.
    """

    if (
        not isinstance(window, dict)
        or window.get("source_type") != "connection"
    ):
        raise ValueError(
            "Expected connection feature window"
        )

    count = window.get("connection_count")
    port_coverage = window.get(
        "dst_port_observed_count"
    )

    # Controlliamo che il numero di connessioni
    # sia un intero positivo.
    #
    # Usiamo type(value) is int per escludere
    # anche i valori booleani.
    if type(count) is not int or count < 1:
        raise ValueError(
            "Invalid connection count"
        )

    # Richiediamo la copertura completa delle
    # porte di destinazione.
    #
    # Se una connessione è priva di porta,
    # questa finestra viene esclusa dal modello.
    #
    # Non trasformiamo le porte mancanti in zero.
    if (
        type(port_coverage) is not int
        or port_coverage != count
    ):
        raise ValueError(
            "Incomplete destination-port coverage"
        )

    vector = []

    # Leggiamo le features sempre nello stesso ordine.
    for name in FEATURE_NAMES:

        value = window.get(name)

        if type(value) is not int or value < 0:
            raise ValueError(
                f"Missing or invalid feature: {name}"
            )

        vector.append(value)

    # Verifichiamo la coerenza dei conteggi.
    #
    # Gli IP differenti non possono essere più
    # numerosi delle connessioni registrate.
    if not (1 <= vector[1] <= count):
        raise ValueError(
            "Invalid unique destination IP count"
        )

    # Le porte differenti non possono superare
    # il numero di connessioni.
    if vector[2] > port_coverage:
        raise ValueError(
            "Invalid unique destination port count"
        )

    # Il massimo per una singola destinazione
    # non può superare il totale delle porte
    # differenti della finestra.
    if vector[3] > vector[2]:
        raise ValueError(
            "Invalid maximum ports per destination"
        )

    # Per poter generare un alert dobbiamo
    # conoscere anche l'intervallo temporale.
    for name in ("window_start", "window_end"):
        if not isinstance(window.get(name), str):
            raise ValueError(
                f"Missing time field: {name}"
            )

    return vector


# ---------------------------------------------------
# 3. MODEL TRAINING
# ---------------------------------------------------

def train_isolation_forest(
    windows,
    contamination=0.05
):
    """
    Addestra Isolation Forest utilizzando
    le finestre temporali valide.

    contamination rappresenta la frazione
    presunta di osservazioni anomale nei dati
    utilizzati per l'addestramento.

    Restituisce:
        - bundle: modello e metadati
        - skipped: finestre escluse
    """

    # scikit-learn accetta contamination
    # nell'intervallo (0, 0.5].
    if (
        isinstance(contamination, bool)
        or not isinstance(
            contamination, (int, float)
        )
        or not math.isfinite(contamination)
        or not 0 < contamination <= 0.5
    ):
        raise ValueError(
            "contamination must be in (0, 0.5]"
        )

    vectors = []
    skipped = []

    # Trasformiamo ogni finestra in una lista
    # ordinata di quattro valori numerici.
    for index, window in enumerate(windows):

        try:
            vector = _to_feature_vector(window)
            vectors.append(vector)

        except ValueError as error:

            # Registriamo le finestre che non possono
            # essere utilizzate, senza sostituire
            # artificialmente i dati mancanti.
            skipped.append({
                "index": index,
                "reason": str(error)
            })

    if len(vectors) < MIN_TRAIN_WINDOWS:
        raise ValueError(
            f"Only {len(vectors)} valid training windows; "
            f"at least {MIN_TRAIN_WINDOWS} required "
            f"({len(skipped)} skipped)."
        )

    # Creiamo il modello Isolation Forest.
    #
    # n_estimators=100:
    # utilizziamo cento alberi di isolamento.
    #
    # contamination=0.05:
    # ipotizziamo il 5% di osservazioni anomale
    # nel dataset di addestramento.
    #
    # random_state=42:
    # rende riproducibile la componente casuale.
    #
    # n_jobs=-1:
    # permette di utilizzare i core disponibili
    # per il training degli alberi.
    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
        n_jobs=-1
    )

    # fit() addestra il modello.
    #
    # L'input è una matrice:
    # ogni riga rappresenta una finestra;
    # ogni colonna rappresenta una feature.
    model.fit(vectors)

    # Salviamo il modello insieme ai metadati.
    #
    # In futuro queste informazioni saranno
    # utili per la tracciabilità degli alert.
    bundle = {
        "model": model,
        "version": MODEL_VERSION,
        "features": FEATURE_NAMES,
        "window_seconds": 60,
        "training_samples": len(vectors),
        "trained_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "sklearn_version": sklearn.__version__,
    }

    return bundle, skipped


# ---------------------------------------------------
# 4. MODEL PERSISTENCE
# ---------------------------------------------------

def save_model(
    bundle,
    model_path=DEFAULT_MODEL_PATH
):
    """
    Salva il modello addestrato sul disco.
    """

    model_path = Path(model_path)

    # Creiamo la cartella models se non esiste.
    model_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # joblib.dump serializza il modello.
    # In questo modo possiamo riutilizzarlo
    # senza doverlo addestrare ad ogni esecuzione.
    joblib.dump(bundle, model_path)


def load_model(
    model_path=DEFAULT_MODEL_PATH
):
    """
    Carica un modello creato dalla nostra applicazione.

    IMPORTANTE:
    joblib può eseguire codice durante il caricamento.
    Non caricare file provenienti da utenti sconosciuti.
    """

    bundle = joblib.load(model_path)

    # Verifichiamo che il modello utilizzi
    # lo schema e la versione corretti.
    #
    # Il confronto con la versione di scikit-learn
    # evita di utilizzare accidentalmente
    # ambienti incompatibili.
    if (
        not isinstance(bundle, dict)
        or bundle.get("version") != MODEL_VERSION
        or tuple(
            bundle.get("features", ())
        ) != FEATURE_NAMES
        or bundle.get("window_seconds") != 60
        or bundle.get("sklearn_version")
            != sklearn.__version__
    ):
        raise ValueError(
            "Incompatible model metadata or "
            "scikit-learn version"
        )

    return bundle


# ---------------------------------------------------
# 5. ANOMALY DETECTION
# ---------------------------------------------------

def detect_ml_anomalies(windows, bundle):
    """
    Analizza nuove finestre tramite Isolation Forest.

    Restituisce:
        alerts:
            anomalie individuate dal modello.

        analyzed_windows:
            numero di finestre effettivamente
            analizzate.

        skipped_windows:
            finestre escluse per dati incompleti.
    """

    # Prima di utilizzare il modello controlliamo
    # che sia compatibile con le nostre features.
    if (
        bundle.get("version") != MODEL_VERSION
        or tuple(bundle.get("features", ()))
            != FEATURE_NAMES
        or bundle.get("window_seconds") != 60
    ):
        raise ValueError(
            "Model does not match feature schema"
        )

    usable = []
    vectors = []
    skipped = []

    # Prepariamo i dati da sottoporre al modello.
    for index, window in enumerate(windows):

        try:
            vector = _to_feature_vector(window)

            usable.append(window)
            vectors.append(vector)

        except ValueError as error:

            skipped.append({
                "index": index,
                "reason": str(error)
            })

    # Se nessuna finestra è analizzabile,
    # restituiamo un risultato vuoto.
    #
    # Non generiamo falsi alert a causa
    # dell'assenza di informazioni.
    if not vectors:
        return {
            "alerts": [],
            "analyzed_windows": 0,
            "skipped_windows": skipped
        }

    model = bundle["model"]

    # predict() restituisce:
    #  1 = osservazione classificata normale
    # -1 = osservazione classificata anomala
    predictions = model.predict(vectors)

    # decision_function() fornisce un punteggio.
    #
    # Valori negativi -> anomalie
    # Valori >= 0     -> osservazioni normali
    #
    # Più il punteggio è negativo, più il modello
    # considera anomala l'osservazione rispetto
    # alla soglia di decisione appresa.
    scores = model.decision_function(vectors)

    alerts = []

    # zip() associa ogni finestra alla sua
    # previsione e al relativo punteggio.
    for window, vector, prediction, decision in zip(
        usable,
        vectors,
        predictions,
        scores
    ):

        # Ignoriamo le finestre classificate normali.
        if int(prediction) != -1:
            continue

        # Invertiamo il segno del decision score
        # per ottenere un anomaly_score positivo.
        #
        # Questo punteggio NON è una probabilità.
        anomaly_score = -float(decision)

        # Creiamo un alert strutturato.
        alerts.append({
            # Indica se l'anomalia riguarda
            # un singolo host o l'intera rete.
            "analysis_scope": window.get("analysis_scope"),

            # Indirizzo IP dell'host monitorato.
            # Vale None per le statistiche globali.
            "host_ip": window.get("host_ip"),

            # Direzione del traffico rispetto all'host.
            "traffic_direction": window.get("traffic_direction"),
            
            "type": "statistical_anomaly",

            "detection_method": "isolation_forest",

            "model_version": bundle["version"],

            "window_start": window["window_start"],

            "window_end": window["window_end"],

            "anomaly_score": anomaly_score,

            # Conserviamo anche il punteggio originale.
            "decision_score": float(decision),

            # Memorizziamo i valori utilizzati
            # dal modello per questa decisione.
            "features_used": dict(
                zip(FEATURE_NAMES, vector)
            ),

            "reason": (
                "Unusual connection pattern compared "
                "with the training windows; "
                "further investigation required."
            )
        })

    return {
        "alerts": alerts,
        "analyzed_windows": len(vectors),
        "skipped_windows": skipped
    }


# ---------------------------------------------------
# 6. COMMAND-LINE EXECUTION
# ---------------------------------------------------

def main():
    """
    Permette di utilizzare il modulo dal terminale.

    Modalità:
        train  -> addestra e salva il modello
        detect -> carica il modello e analizza i log
    """

    parser = argparse.ArgumentParser(
        description="Connection Isolation Forest"
    )

    parser.add_argument(
        "mode",
        choices=("train", "detect")
    )

    parser.add_argument(
        "log_file",
        type=Path
    )

    parser.add_argument(
        "--model-path",
        type=Path,
        default=DEFAULT_MODEL_PATH
    )

    args = parser.parse_args()

    # Riutilizziamo la pipeline già sviluppata.
    events, errors = parse_connection_log(
        args.log_file
    )

    windows = extract_connection_features(
        events,
        window_seconds=60
    )

    print(f"Valid events: {len(events)}")
    print(f"Invalid rows: {len(errors)}")
    print(f"Time windows: {len(windows)}")

    if args.mode == "train":

        # Addestriamo il modello sulle finestre.
        bundle, skipped = train_isolation_forest(
            windows
        )

        # Salviamo il modello e i suoi metadati.
        save_model(
            bundle,
            args.model_path
        )

        print(f"Model saved: {args.model_path}")
        print(
            f"Training windows: "
            f"{bundle['training_samples']}"
        )
        print(f"Skipped windows: {len(skipped)}")

    else:

        # Carichiamo il modello precedentemente
        # addestrato e salvato sul disco.
        bundle = load_model(
            args.model_path
        )

        result = detect_ml_anomalies(
            windows,
            bundle
        )

        print(
            json.dumps(
                result,
                indent=2
            )
        )


if __name__ == "__main__":
    main()
