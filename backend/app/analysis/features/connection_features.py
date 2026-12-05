
import json

from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.app.analysis.features.extended_features import ExtendedWindowStats

# Importiamo il parser sviluppato precedentemente.
# Questo componente ci restituisce già eventi
# validati e normalizzati.
from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)


# ---------------------------------------------------
# 1. TIMESTAMP VALIDATION
# ---------------------------------------------------

def _read_utc_timestamp(value):
    """
    Converte un timestamp ISO 8601 in un oggetto
    datetime con fuso orario UTC.

    Esempio:
    2026-11-21T10:30:15+00:00

    La conversione in UTC è necessaria per
    raggruppare correttamente eventi provenienti
    da sorgenti con fusi orari differenti.
    """

    if not isinstance(value, str):
        raise ValueError(
            "Event timestamp must be an ISO 8601 string"
        )

    try:
        # fromisoformat converte la stringa
        # in un oggetto datetime.
        #
        # replace() permette di gestire anche
        # il suffisso Z, che indica UTC.
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

    except ValueError as error:
        raise ValueError(
            f"Invalid event timestamp: {value}"
        ) from error

    # Non accettiamo timestamp privi di timezone:
    # non sapremmo come collocarli correttamente
    # nelle finestre temporali UTC.
    if parsed.tzinfo is None:
        raise ValueError(
            "Event timestamp must include a timezone"
        )

    # Uniformiamo tutti i timestamp a UTC.
    return parsed.astimezone(timezone.utc)


# ---------------------------------------------------
# 2. FEATURE EXTRACTION
# ---------------------------------------------------

def extract_connection_features(
    events,
    window_seconds=60
):
    """
    Raggruppa gli eventi di connessione in finestre
    temporali e calcola le caratteristiche numeriche.

    Parametri:
        events: lista di connessioni normalizzate
        window_seconds: durata delle finestre

    Restituisce:
        lista di dizionari, uno per ogni finestra
        temporale contenente almeno un evento.
    """

    # Controlliamo che la durata della finestra
    # sia un numero intero positivo.
    if (
        not isinstance(window_seconds, int)
        or isinstance(window_seconds, bool)
        or window_seconds <= 0
    ):
        raise ValueError(
            "window_seconds must be a positive integer"
        )

    # Utilizziamo un dizionario per raccogliere
    # le statistiche delle finestre.
    #
    # La chiave sarà il timestamp Unix che
    # identifica l'inizio della finestra.
    #
    # Questo approccio funziona anche se gli
    # eventi non sono ordinati cronologicamente.
    windows = {}

    for index, event in enumerate(events, start=1):

        # Verifichiamo che l'input sia effettivamente
        # un evento di connessione normalizzato.
        if (
            not isinstance(event, dict)
            or event.get("source_type") != "connection"
        ):
            raise ValueError(
                f"Event {index} is not a normalized connection"
            )

        # Convertiamo il timestamp in datetime UTC.
        timestamp = _read_utc_timestamp(
            event.get("timestamp")
        )

        # ------------------------------------------------
        # CALCOLO DELLA FINESTRA TEMPORALE
        # ------------------------------------------------

        # timestamp.timestamp() restituisce i secondi
        # trascorsi dal 1 gennaio 1970.
        #
        # Dividiamo per window_seconds utilizzando //
        # (divisione intera), poi moltiplichiamo
        # nuovamente per la durata della finestra.
        #
        # Esempio:
        # 10:30:05 -> 10:30:00
        # 10:30:48 -> 10:30:00
        # 10:31:00 -> 10:31:00
        window_start_seconds = (
            int(timestamp.timestamp()) // window_seconds
        ) * window_seconds

        # Se questa finestra non esiste ancora,
        # creiamo la struttura che conterrà
        # tutte le statistiche.
        if window_start_seconds not in windows:

            windows[window_start_seconds] = {
                # Associa a ogni coppia (IP origine, IP destinazione)
                # l'insieme delle porte differenti contattate.
                "_ports_by_pair": {},
                "_extended": ExtendedWindowStats(),
                "connection_count": 0,
                # Conta quanti eventi della finestra contengono
                # effettivamente una porta di destinazione.
                "dst_port_observed_count": 0,
                # Utilizziamo set perché conservano
                # soltanto elementi differenti.
                "_dst_ips": set(),
                "_dst_ports": set(),
                # Per ogni IP di destinazione conserveremo
                # l'insieme delle porte differenti contattate.
                #
                # Esempio:
                # {
                #    "192.168.1.1": {21, 22, 80},
                #    "8.8.8.8": {53}
                # }
                "_ports_by_dst_ip": {},

                "total_bytes_sent": 0,
                "bytes_sent_observed_count": 0,

                "total_bytes_received": 0,
                "bytes_received_observed_count": 0,

                "_duration_sum": 0.0,
                "duration_observed_count": 0,
            }

        # Recuperiamo le statistiche della finestra
        # alla quale appartiene l'evento corrente.
        current = windows[window_start_seconds]

        # Ogni record rappresenta una connessione
        # registrata da Zeek.
        current["connection_count"] += 1

        # Statistiche aggiuntive, mantenendo gli accumulatori legacy.
        current["_extended"].observe(event, timestamp)

       
        # ------------------------------------------------
        # DESTINATION IPs AND PORTS
        # ------------------------------------------------

        # Recuperiamo l'indirizzo IP e la porta
        # di destinazione dell'evento corrente.
        src_ip = event.get("src_ip")
        dst_ip = event.get("dst_ip")
        dst_port = event.get("dst_port")


        # 1. UNIQUE DESTINATION IPs
        #
        # Se l'indirizzo IP è disponibile, lo aggiungiamo
        # all'insieme degli indirizzi della finestra.
        #
        # Utilizziamo un set perché elimina automaticamente
        # i duplicati: lo stesso IP viene contato una sola volta.
        if dst_ip is not None:
            current["_dst_ips"].add(dst_ip)


        # 2. UNIQUE DESTINATION PORTS
        #
        # Se la porta è disponibile, aggiorniamo il conteggio
        # dei record con porta osservata e l'insieme delle porte.
        if dst_port is not None:

            # Conta quante connessioni contengono
            # effettivamente una porta di destinazione.
            current["dst_port_observed_count"] += 1

            # Aggiunge la porta all'insieme generale
            # delle porte differenti della finestra.
            current["_dst_ports"].add(dst_port)


            # 3. PORTS GROUPED BY DESTINATION IP
            #
            # Associa le porte all'indirizzo IP specifico.
            # Serve al Behavioral Detection Engine per
            # individuare possibili port scanning.
            if dst_ip is not None:

                # Se l'IP non è ancora presente nel dizionario,
                # setdefault() crea un insieme vuoto.
                current["_ports_by_dst_ip"].setdefault(
                    dst_ip,
                    set()
                ).add(dst_port)

                # Aggiunge la porta all'insieme
                # relativo a questo indirizzo IP
                if src_ip is not None:

                    # Nuova funzionalità:
                    # raggruppiamo le porte per coppia
                    # (originatore, destinatario).
                    #
                    # Serve per distinguere una scansione
                    # proveniente da un singolo host
                    # da connessioni di sorgenti differenti.
                    pair = (src_ip, dst_ip)

                    current["_ports_by_pair"].setdefault(
                        pair, set()
                    ).add(dst_port)

        # ------------------------------------------------
        # UNIQUE DESTINATION PORTS
        # ------------------------------------------------

        if event.get("dst_port") is not None:
            current["_dst_ports"].add(
                event["dst_port"]
            )

        # ------------------------------------------------
        # BYTES SENT
        # ------------------------------------------------

        # None significa "informazione non disponibile".
        #
        # Non dobbiamo trasformarlo in zero.
        # Se il campo è presente, anche un valore
        # pari a zero è una misura valida.
        if event.get("bytes_sent") is not None:

            current["total_bytes_sent"] += (
                event["bytes_sent"]
            )

            # Contiamo quanti eventi hanno realmente
            # fornito questa informazione.
            current["bytes_sent_observed_count"] += 1

        # ------------------------------------------------
        # BYTES RECEIVED
        # ------------------------------------------------

        if event.get("bytes_received") is not None:

            current["total_bytes_received"] += (
                event["bytes_received"]
            )

            current["bytes_received_observed_count"] += 1

        # ------------------------------------------------
        # CONNECTION DURATION
        # ------------------------------------------------

        # Per calcolare una media dobbiamo conoscere
        # sia la somma delle durate sia il numero
        # delle durate effettivamente disponibili.
        if event.get("duration") is not None:

            current["_duration_sum"] += (
                event["duration"]
            )

            current["duration_observed_count"] += 1

    # ---------------------------------------------------
    # 3. BUILD OUTPUT FEATURES
    # ---------------------------------------------------

    results = []

    # sorted() ordina le finestre cronologicamente.
    #
    # I log originali potrebbero infatti non essere
    # ordinati per timestamp.
    for start_seconds, current in sorted(
        windows.items()
    ):

        # Convertiamo l'inizio della finestra
        # dal formato Unix a datetime UTC.
        start = datetime.fromtimestamp(
            start_seconds,
            tz=timezone.utc
        )

        # Calcoliamo la fine della finestra.
        end = start + timedelta(
            seconds=window_seconds
        )

        # Calcoliamo la durata media soltanto
        # se almeno un evento dispone di una durata.
        #
        # In caso contrario restituiamo None.
        if current["duration_observed_count"] > 0:

            mean_duration = (
                current["_duration_sum"]
                / current["duration_observed_count"]
            )

        else:
            mean_duration = None

        # Per i byte applichiamo lo stesso principio:
        # nessun dato disponibile -> None.
        #
        # Se soltanto alcuni record hanno i byte,
        # la somma sarà parziale: il contatore
        # observed_count permette di riconoscerlo.
        sent = (
            current["total_bytes_sent"]
            if current["bytes_sent_observed_count"] > 0
            else None
        )

        received = (
            current["total_bytes_received"]
            if current["bytes_received_observed_count"] > 0
            else None
        )
        # Dizionario IP -> insieme delle porte contattate.
        ports_by_ip = current["_ports_by_dst_ip"]

        if ports_by_ip:

            # Troviamo l'IP con il maggior numero di
            # porte differenti.
            #
            # In caso di parità, utilizziamo l'IP stesso
            # per ottenere un risultato deterministico.
            target_ip = max(
                ports_by_ip,
                key=lambda ip: (len(ports_by_ip[ip]), ip)
            )

            max_ports = len(ports_by_ip[target_ip])

        else:
            # Nessuna porta disponibile in questa finestra.
            target_ip = None
            max_ports = 0
        
        # Recuperiamo le porte raggruppate per
        # coppia sorgente-destinazione.
        pair_ports = current["_ports_by_pair"]

        if pair_ports:

            # Selezioniamo la coppia con più porte
            # differenti contattate nella finestra.
            #
            # Il secondo criterio rende deterministico
            # il risultato in caso di parità.
            top_pair = max(
                pair_ports,
                key=lambda pair: (
                    len(pair_ports[pair]),
                    pair
                )
            )

            max_pair_ports = len(pair_ports[top_pair])

            # top_pair è una tupla:
            # (indirizzo origine, indirizzo destinazione).
            max_pair_src_ip = top_pair[0]
            max_pair_dst_ip = top_pair[1]

        else:
            max_pair_ports = 0
            max_pair_src_ip = None
            max_pair_dst_ip = None

        # Costruiamo il dizionario finale.
        # Non includiamo i set e gli accumulatori
        # temporanei utilizzati durante i calcoli.
        features = {
            "dst_port_observed_count":
                current["dst_port_observed_count"],
            "max_unique_ports_single_dst_ip": max_ports,
            "max_ports_dst_ip": target_ip,
            "window_start": start.isoformat(),
            "window_end": end.isoformat(),

            "source_type": "connection",

            "connection_count":
                current["connection_count"],

            "unique_dst_ips":
                len(current["_dst_ips"]),

            "unique_dst_ports":
                len(current["_dst_ports"]),

            "total_bytes_sent": sent,

            "bytes_sent_observed_count":
                current["bytes_sent_observed_count"],

            "total_bytes_received": received,

            "bytes_received_observed_count":
                current["bytes_received_observed_count"],

            "mean_duration": mean_duration,

            "duration_observed_count":
                current["duration_observed_count"],
            
            "max_unique_ports_single_pair": max_pair_ports,
            "max_pair_src_ip": max_pair_src_ip,
            "max_pair_dst_ip": max_pair_dst_ip
        }

        # Aggiungiamo soltanto nuovi campi: v1 e v2 mantengono le
        # quattro feature originali e lo stesso ordine del vettore.
        features.update(current["_extended"].finalize(features))
        results.append(features)

    return results


# ---------------------------------------------------
# 4. MANUAL EXECUTION
# ---------------------------------------------------

if __name__ == "__main__":

    # Percorso del file Zeek.
    # Il comando va eseguito dalla directory
    # principale del repository.
    file_path = Path("sample_logs/conn.log")

    if not file_path.exists():
        raise SystemExit(
            f"Missing sample file: {file_path}"
        )

    # Prima fase: utilizziamo il parser esistente
    # per ottenere eventi validati e normalizzati.
    events, errors = parse_connection_log(
        file_path
    )

    # Seconda fase: estraiamo le features utilizzando
    # finestre temporali di 60 secondi.
    features = extract_connection_features(
        events,
        window_seconds=60
    )

    # Stampiamo un riepilogo dell'analisi.
    print(f"Normalized events: {len(events)}")
    print(f"Discarded log rows: {len(errors)}")
    print(f"Time windows: {len(features)}")

    # Visualizziamo la prima finestra elaborata.
    if features:
        print(
            json.dumps(
                features[0],
                indent=4
            )
        )
