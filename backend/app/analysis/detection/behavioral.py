
import json
from pathlib import Path

# Importiamo i due componenti già sviluppati.
from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)

from backend.app.analysis.features.connection_features import (
    extract_connection_features
)


# ---------------------------------------------------
# 1. DETECTION THRESHOLDS
# ---------------------------------------------------

# Definiamo le soglie iniziali per le regole.
#
# Sono valori sperimentali: in futuro potremo
# modificarli sulla base dei risultati dei test.
#
# Tutte le soglie fanno riferimento a finestre
# temporali di 60 secondi.

DEFAULT_THRESHOLDS = {

    # Porte differenti contattate dalla stessa
    # sorgente verso la stessa destinazione.
    "multiport_unique_ports": 15,

    # Numero di connessioni per singolo host
    # e direzione in 60 secondi.
    "high_connection_count": 100,

    # Numero di connessioni nell'intera rete.
    # Valore iniziale da calibrare.
    "network_high_connection_count": 1000,
}


# ---------------------------------------------------
# 2. THRESHOLD VALIDATION
# ---------------------------------------------------

def _validated_thresholds(overrides=None):
    """
    Restituisce le soglie da utilizzare.

    È possibile usare quelle predefinite oppure
    specificarne alcune personalizzate.
    """

    if overrides is None:
        overrides = {}

    if not isinstance(overrides, dict):
        raise TypeError(
            "Threshold overrides must be a dictionary"
        )

    # Verifichiamo che non siano stati specificati
    # nomi di soglie inesistenti.
    #
    # L'operatore - tra set restituisce gli elementi
    # che esistono nel primo insieme ma non nel secondo.
    unknown = set(overrides) - set(DEFAULT_THRESHOLDS)

    if unknown:
        raise ValueError(
            f"Unknown thresholds: {sorted(unknown)}"
        )

    # Uniamo le soglie predefinite con le eventuali
    # soglie personalizzate.
    #
    # I valori di overrides prevalgono su quelli
    # presenti in DEFAULT_THRESHOLDS.
    settings = {
        **DEFAULT_THRESHOLDS,
        **overrides
    }

    for name, value in settings.items():

        # Le soglie devono essere interi positivi.
        #
        # Escludiamo esplicitamente i booleani,
        # perché Python considera bool una
        # sottoclasse di int.
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
        ):
            raise ValueError(
                f"Threshold '{name}' "
                "must be a positive integer"
            )

    return settings


# ---------------------------------------------------
# 3. INPUT VALIDATION
# ---------------------------------------------------

def _validate_window(window):
    """
    Controlla che una finestra contenga
    le informazioni richieste dalle regole.
    """

    if not isinstance(window, dict):
        raise ValueError(
            "Each window must be a dictionary"
        )

    # Questi campi sono indispensabili
    # per il funzionamento del motore.
    required = (
        "window_start",
        "window_end",
        "connection_count",
        "max_unique_ports_single_dst_ip",
        "max_ports_dst_ip",
    )

    # Individuiamo tutti i campi mancanti.
    missing = [
        name for name in required
        if name not in window
    ]

    if missing:
        raise ValueError(
            f"Missing window features: {missing}"
        )

    # Verifichiamo che i conteggi siano interi
    # non negativi.
    for name in (
        "connection_count",
        "max_unique_ports_single_dst_ip"
    ):

        value = window[name]

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ValueError(
                f"Invalid numeric feature: {name}"
            )

    # Le porte differenti di una stessa destinazione
    # non possono superare il numero totale
    # delle connessioni registrate.
    if (
        window["max_unique_ports_single_dst_ip"]
        > window["connection_count"]
    ):
        raise ValueError(
            "Number of unique ports cannot "
            "exceed connection count"
        )

    # Se abbiamo rilevato delle porte,
    # dobbiamo conoscere anche il destinatario.
    if (
        window["max_unique_ports_single_dst_ip"] > 0
        and not window["max_ports_dst_ip"]
    ):
        raise ValueError(
            "Destination IP is required when "
            "destination ports are present"
        )


# ---------------------------------------------------
# 4. BEHAVIORAL RULE BR-001
#    POSSIBLE PORT SCAN
# ---------------------------------------------------


def _port_scan_rule(window, thresholds):
    """
    Rileva molte porte differenti contattate
    dalla stessa sorgente verso la stessa
    destinazione in una finestra temporale.
    """

    # Per i dati della nuova Feature Extraction
    # utilizziamo il conteggio per coppia IP.
    if "max_unique_ports_single_pair" in window:

        ports = window["max_unique_ports_single_pair"]

        source = window.get("max_pair_src_ip")
        target = window.get("max_pair_dst_ip")

    else:

        # Compatibilità con i vecchi test e
        # con le finestre generate in precedenza.
        ports = window["max_unique_ports_single_dst_ip"]

        source = window.get("host_ip")
        target = window["max_ports_dst_ip"]

    threshold = thresholds["multiport_unique_ports"]

    # Nessuna segnalazione se non superiamo
    # la soglia configurata.
    if ports < threshold:
        return None

    return {
        "rule_id": "BR-001",
        "type": "possible_port_scan",
        "detection_method": "behavioral_rule",
        "severity": "medium",

        "window_start": window["window_start"],
        "window_end": window["window_end"],

        # Identifichiamo entrambi gli endpoint.
        "source_ip": source,
        "target_ip": target,

        "observed_value": ports,
        "threshold": threshold,

        "reason": (
            f"{ports} distinct ports were contacted "
            f"from {source} to {target} within "
            "one time window. "
            "Possible port scanning activity."
        )
    }

    """
    Verifica se sono state contattate molte
    porte differenti sullo stesso IP.

    Restituisce:
        - un dizionario alert se la regola scatta;
        - None se non viene superata la soglia.
    """

    # Recuperiamo il numero massimo di porte
    # differenti osservate sullo stesso IP.
    ports = window["max_unique_ports_single_dst_ip"]

    # Recuperiamo la soglia configurata.
    threshold = thresholds["multiport_unique_ports"]

    # Se il numero osservato è inferiore alla
    # soglia, non abbiamo un alert.
    if ports < threshold:
        return None

    # Individuiamo l'IP interessato.
    target = window["max_ports_dst_ip"]

    # Costruiamo un alert strutturato.
    #
    # Questo formato potrà essere utilizzato
    # dal backend, dalla dashboard e dal database.
    #
    # Usiamo un identificativo stabile della regola
    # per riconoscerla anche in futuro.
    return {
        "rule_id": "BR-001",

        "type": "possible_port_scan",

        "detection_method": "behavioral_rule",

        "severity": "medium",

        "window_start": window["window_start"],

        "window_end": window["window_end"],

        "target_ip": target,

        # Valore effettivamente osservato.
        "observed_value": ports,

        # Valore minimo che attiva la regola.
        "threshold": threshold,

        # Spiegazione leggibile dall'utente.
        "reason": (
            f"{ports} distinct destination ports "
            f"were contacted on {target} "
            "within one time window. "
            "This may indicate port probing "
            "and requires investigation."
        )
    }


# ---------------------------------------------------
# 5. BEHAVIORAL RULE BR-002
#    HIGH CONNECTION VOLUME
# ---------------------------------------------------

def _high_connection_rule(window, thresholds):
    """
    Segnala un numero elevato di connessioni
    all'interno della stessa finestra temporale.

    Questa regola utilizza una soglia fissa:
    non effettua ancora un confronto con
    il comportamento storico del dispositivo.
    """

    # Numero di connessioni nella finestra.
    count = window["connection_count"]

    # Se stiamo analizzando la rete complessiva,
    # utilizziamo la soglia network-level.
    if window.get("analysis_scope") == "network":

        threshold = thresholds[
            "network_high_connection_count"
        ]

    else:

        # Per le finestre dei singoli dispositivi
        # manteniamo la soglia host-level.
        threshold = thresholds[
            "high_connection_count"
        ]
        
    if count < threshold:
        return None

    return {
        "rule_id": "BR-002",

        "type": "high_connection_volume",

        "detection_method": "behavioral_rule",

        "severity": "low",

        "window_start": window["window_start"],

        "window_end": window["window_end"],

        # Questa regola riguarda l'intera finestra,
        # quindi non individua un IP specifico.
        "target_ip": None,

        "observed_value": count,

        "threshold": threshold,

        "reason": (
            f"{count} connection records occurred "
            "within one time window. "
            "This exceeds the configured fixed "
            "threshold; it does not establish "
            "malicious activity."
        )
    }


# ---------------------------------------------------
# 6. BEHAVIORAL DETECTION ENGINE
# ---------------------------------------------------


def detect_behavioral_anomalies(
    feature_windows,
    thresholds=None
):
    """
    Applica le regole alle finestre temporali.

    Supporta:
    - network-level analysis;
    - host-level analysis;
    - finestre legacy dei test precedenti.
    """

    settings = _validated_thresholds(thresholds)
    alerts = []

    for window in feature_windows:

        # Riutilizziamo la validazione esistente.
        _validate_window(window)

        scope = window.get(
            "analysis_scope",
            "legacy"
        )

        # L'analisi globale può generare alert
        # sul volume complessivo delle connessioni.
        #
        # Evitiamo di duplicare il rilevamento
        # delle scansioni già effettuato per host.
        if scope == "network":

            rules = (
                _high_connection_rule,
            )

        else:

            # Le finestre host-level utilizzano
            # entrambe le regole.
            #
            # BR-001 sfrutta le nuove informazioni
            # sulle coppie sorgente-destinazione.
            rules = (
                _port_scan_rule,
                _high_connection_rule
            )

        for rule in rules:

            alert = rule(window, settings)

            if alert is None:
                continue

            # Aggiungiamo il contesto che servirà
            # successivamente alla dashboard.
            alert["analysis_scope"] = scope

            alert["host_ip"] = window.get(
                "host_ip"
            )

            alert["traffic_direction"] = window.get(
                "traffic_direction"
            )

            alerts.append(alert)

    return alerts



# ---------------------------------------------------
# 7. MANUAL EXECUTION
# ---------------------------------------------------

if __name__ == "__main__":

    file_path = Path("sample_logs/conn.log")

    if not file_path.exists():
        raise SystemExit(
            f"File not found: {file_path}"
        )

    # STEP 1: elaboriamo i log con il parser.
    events, errors = parse_connection_log(
        file_path
    )

    # STEP 2: estraiamo le features.
    windows = extract_connection_features(
        events,
        window_seconds=60
    )

    # STEP 3: applichiamo il motore comportamentale.
    alerts = detect_behavioral_anomalies(
        windows
    )

    # Stampiamo le statistiche dell'analisi.
    print(f"Valid events: {len(events)}")
    print(f"Invalid rows: {len(errors)}")
    print(f"Time windows: {len(windows)}")
    print(f"Behavioral alerts: {len(alerts)}")

    # Visualizziamo i primi cinque alert.
    #
    # json.dumps converte il dizionario Python
    # in JSON leggibile.
    for alert in alerts[:5]:
        print(
            json.dumps(
                alert,
                indent=2
            )
        )
