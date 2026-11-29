
"""
Hybrid Detection Engine.

Correla gli alert provenienti da:
- Behavioral Detection Engine
- Isolation Forest Engine

Gli alert riferiti allo stesso host, direzione
e intervallo temporale vengono raggruppati
in un unico evento.

Le evidenze originali rimangono disponibili.
"""


def correlate_alerts(ml_alerts, behavioral_alerts):
    """
    Combina gli alert dei due motori.

    Parameters
    ----------
    ml_alerts:
        Lista di alert di Isolation Forest.

    behavioral_alerts:
        Lista di alert delle Behavioral Rules.

    Returns
    -------
    list:
        Eventi correlati e ordinati nel tempo.
    """

    # Dizionario degli eventi.
    #
    # Ogni chiave rappresenta un preciso contesto
    # di analisi e una finestra temporale.
    grouped = {}

    # Associa a ogni lista il metodo di rilevamento
    # che ci aspettiamo nei suoi alert.
    detector_outputs = (
        ("isolation_forest", ml_alerts),
        ("behavioral_rule", behavioral_alerts),
    )

    # -------------------------------------------------
    # STEP 1 - VALIDAZIONE E CORRELAZIONE
    # -------------------------------------------------

    for expected_method, alerts in detector_outputs:

        for alert in alerts:

            # Verifichiamo che ogni alert sia
            # rappresentato da un dizionario.
            if not isinstance(alert, dict):
                raise TypeError(
                    "Each alert must be a dictionary"
                )

            # Verifichiamo che l'alert provenga
            # dal motore dichiarato.
            if alert.get("detection_method") != expected_method:
                raise ValueError(
                    "Unexpected detection_method"
                )

            # Questi campi identificano il contesto
            # della segnalazione.
            required_fields = (
                "analysis_scope",
                "traffic_direction",
                "window_start",
                "window_end",
            )

            for field in required_fields:
                if not alert.get(field):
                    raise ValueError(
                        f"Missing required field: {field}"
                    )

            scope = alert["analysis_scope"]
            host_ip = alert.get("host_ip")
            direction = alert["traffic_direction"]

            # Una finestra host-level deve riferirsi
            # a un dispositivo e a una direzione.
            if scope == "host":

                if not host_ip:
                    raise ValueError(
                        "Host-level alert requires host_ip"
                    )

                if direction not in ("inbound", "outbound"):
                    raise ValueError(
                        "Invalid host traffic direction"
                    )

            # Una finestra network-level rappresenta
            # il traffico complessivo della rete.
            elif scope == "network":

                if host_ip is not None or direction != "both":
                    raise ValueError(
                        "Invalid network-level alert"
                    )

            else:
                raise ValueError(
                    f"Unsupported analysis scope: {scope}"
                )

            # Due alert vengono correlati solo
            # quando tutti questi valori coincidono.
            key = (
                scope,
                host_ip,
                direction,
                alert["window_start"],
                alert["window_end"],
            )

            # Se questo contesto non è ancora
            # presente, creiamo un nuovo gruppo.
            if key not in grouped:

                grouped[key] = {
                    "analysis_scope": scope,
                    "host_ip": host_ip,
                    "traffic_direction": direction,
                    "window_start": alert["window_start"],
                    "window_end": alert["window_end"],
                    "evidence": [],
                }

            # Conserviamo l'alert originale.
            #
            # Evitiamo di inserire due volte
            # lo stesso identico dizionario.
            #
            # Alert distinti nella stessa finestra
            # rimangono invece disponibili.
            if alert not in grouped[key]["evidence"]:
                grouped[key]["evidence"].append(
                    alert.copy()
                )

    # -------------------------------------------------
    # STEP 2 - CREAZIONE DEGLI EVENTI IBRIDI
    # -------------------------------------------------

    hybrid_events = []

    for group in grouped.values():

        evidence = group["evidence"]

        # Individuiamo i motori che hanno
        # prodotto almeno una segnalazione.
        methods = sorted({
            alert["detection_method"]
            for alert in evidence
        })

        has_ml = "isolation_forest" in methods
        has_behavioral = "behavioral_rule" in methods

        # Recuperiamo gli identificatori delle
        # regole comportamentali attivate.
        rule_ids = sorted({
            alert["rule_id"]
            for alert in evidence
            if alert.get("rule_id") is not None
        })

        # Recuperiamo gli anomaly score
        # generati da Isolation Forest.
        #
        # Il nostro modello restituisce uno
        # score positivo per gli alert:
        # valori maggiori indicano una deviazione
        # più marcata dalla soglia del modello.
        scores = [
            alert["anomaly_score"]
            for alert in evidence
            if (
                alert["detection_method"]
                == "isolation_forest"
                and isinstance(
                    alert.get("anomaly_score"),
                    (int, float)
                )
            )
        ]

        # -------------------------------------------------
        # STEP 3 - PRIORITIZZAZIONE
        # -------------------------------------------------
        #
        # Le priorità sono regole operative iniziali,
        # non probabilità di attacco.
        #
        # HIGH:
        #   BR-001 e Isolation Forest concordano.
        #
        # MEDIUM:
        #   Entrambi i motori segnalano, oppure
        #   è presente BR-001 da solo.
        #
        # LOW:
        #   Un solo motore segnala un evento
        #   che non soddisfa i casi precedenti.

        if has_ml and "BR-001" in rule_ids:
            priority = "high"

        elif (
            (has_ml and has_behavioral)
            or "BR-001" in rule_ids
        ):
            priority = "medium"

        else:
            priority = "low"

        # -------------------------------------------------
        # STEP 4 - OUTPUT STRUTTURATO
        # -------------------------------------------------

        event = {
            "type": "hybrid_event",

            "analysis_scope": group["analysis_scope"],
            "host_ip": group["host_ip"],
            "traffic_direction": group["traffic_direction"],

            "window_start": group["window_start"],
            "window_end": group["window_end"],

            "priority": priority,

            "detected_by_both": (
                has_ml and has_behavioral
            ),

            "detection_methods": methods,
            "rule_ids": rule_ids,

            # Numero di alert originali correlati.
            "alert_count": len(evidence),

            # Score massimo fra eventuali
            # segnalazioni statistiche.
            # None se Isolation Forest non segnala.
            "max_anomaly_score": (
                max(scores) if scores else None
            ),

            # Evidenze complete:
            # motivo, features, modello, soglie,
            # IP coinvolti e regole attivate.
            "evidence": evidence,
        }

        hybrid_events.append(event)

    # -------------------------------------------------
    # STEP 5 - ORDINAMENTO
    # -------------------------------------------------

    # Ordiniamo per intervallo e contesto.
    # Ogni evento rimane indipendente dagli altri.
    hybrid_events.sort(
        key=lambda event: (
            event["window_start"],
            event["analysis_scope"],
            event["host_ip"] or "",
            event["traffic_direction"],
        )
    )

    return hybrid_events
