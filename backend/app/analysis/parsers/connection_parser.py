
import ipaddress
import json
import math

from datetime import datetime, timezone
from pathlib import Path


# -------------------------------------------------------
# 1. VALIDATION FUNCTIONS
# -------------------------------------------------------
#
# Queste funzioni controllano i valori prima che
# vengano inseriti nel nostro formato normalizzato.
#
# Tenerle separate evita di ripetere gli stessi
# controlli per ogni campo del log.


def _required_text(record, field):
    """
    Legge un campo testuale obbligatorio.

    Se il campo non esiste, non è una stringa oppure
    contiene soltanto spazi, genera un errore.
    """

    value = record.get(field)

    # isinstance verifica il tipo della variabile.
    # Qui vogliamo necessariamente una stringa.
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"Invalid or missing required field: {field}"
        )

    # strip() rimuove eventuali spazi all'inizio
    # e alla fine della stringa.
    return value.strip()


def _optional_text(record, field):
    """
    Legge un campo testuale opzionale.

    Se il campo è assente, restituisce None.
    Se è presente, deve comunque essere valido.
    """

    value = record.get(field)

    # I campi opzionali possono essere assenti.
    # Non dobbiamo considerarli automaticamente errori.
    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError(
            f"Invalid text field: {field}"
        )

    return value


def _required_ip(record, field):
    """
    Verifica un indirizzo IP obbligatorio.

    Supporta sia IPv4 sia IPv6.
    """

    value = _required_text(record, field)

    try:
        # La libreria standard ipaddress controlla
        # la sintassi degli indirizzi IPv4 e IPv6.
        #
        # Per esempio:
        # 192.168.1.10 -> valido
        # 2001:db8::1  -> valido
        # 999.1.1.1    -> non valido
        ipaddress.ip_address(value)

    except ValueError as error:

        # Intercettiamo l'errore originale e
        # ne generiamo uno più comprensibile,
        # indicando quale campo contiene il problema.
        raise ValueError(
            f"Invalid IP address in {field}: {value}"
        ) from error

    return value


def _optional_integer(record, field, maximum=None):
    """
    Verifica un campo che deve contenere un intero.

    Il campo può essere assente.
    Se presente, deve essere >= 0.

    maximum permette di stabilire un limite massimo,
    utile per controllare i numeri di porta.
    """

    value = record.get(field)

    if value is None:
        return None

    # In Python bool è una sottoclasse di int.
    # Per questo controlliamo esplicitamente che
    # True e False non vengano accettati come numeri.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{field} must be an integer"
        )

    # Nessun numero negativo è ammesso.
    # Se maximum è presente controlliamo anche
    # il limite superiore.
    if value < 0 or (
        maximum is not None and value > maximum
    ):
        raise ValueError(
            f"{field} is out of range: {value}"
        )

    return value


def _non_negative_number(record, field, required=False):
    """
    Verifica valori numerici interi o decimali.

    Viene utilizzata per:
    - timestamp
    - duration

    Il valore deve essere finito e non negativo.
    """

    value = record.get(field)

    if value is None:

        # Alcuni campi sono obbligatori, altri no.
        # L'argomento required permette di
        # utilizzare la stessa funzione per entrambi.
        if required:
            raise ValueError(
                f"Missing required field: {field}"
            )

        return None

    if isinstance(value, bool) or not isinstance(
        value, (int, float)
    ):
        raise ValueError(
            f"{field} must be numeric"
        )

    # Convertiamo il numero in float per lavorare
    # con un tipo numerico coerente.
    number = float(value)

    # isfinite() esclude valori particolari come
    # NaN e Infinity che renderebbero inaffidabili
    # i calcoli successivi.
    if not math.isfinite(number) or number < 0:
        raise ValueError(
            f"{field} must be a finite non-negative number"
        )

    return number


# -------------------------------------------------------
# 2. CONNECTION NORMALIZATION
# -------------------------------------------------------

def normalize_connection(record):
    """
    Converte un singolo record Zeek nel formato
    interno utilizzato dal Log Analyzer.
    """
    
    # Ogni riga del conn.log deve rappresentare
    # un oggetto JSON, che Python interpreta
    # come dizionario.
    if not isinstance(record, dict):
        raise ValueError(
            "Expected a JSON object"
        )

    # Recuperiamo e validiamo il timestamp Unix.
    #
    # Zeek utilizza normalmente i secondi
    # trascorsi dal 1 gennaio 1970.
    ts = _non_negative_number(
        record,
        "ts",
        required=True
    )

    try:
        # Convertiamo il timestamp in formato ISO 8601.
        #
        # timezone.utc rende esplicito il fuso orario
        # ed evita ambiguità nei confronti temporali.
        timestamp = datetime.fromtimestamp(
            ts,
            tz=timezone.utc
        ).isoformat()

    except (OSError, OverflowError, ValueError) as error:

        # Un timestamp può essere numerico ma
        # troppo grande per essere convertito.
        raise ValueError(
            "Timestamp outside supported range"
        ) from error

    # Costruiamo il dizionario normalizzato.
    #
    # I nomi dei campi sono scelti dal nostro
    # progetto e non dipendono dal formato Zeek.
    #
    # Questo permetterà in futuro di introdurre
    # altri parser senza modificare i motori
    # di rilevamento delle anomalie.

    return {
        # Conserviamo lo stato della connessione
        # rilevato da Zeek per le analisi diagnostiche.
        "conn_state": record.get("conn_state"),
        
        "timestamp": timestamp,

        # Identifica il tipo di sorgente.
        "source_type": "connection",

        # UID Zeek: utile per correlare conn.log
        # con altri log, come http.log e dns.log.
        "uid": _optional_text(
            record,
            "uid"
        ),

        # IP dell'originatore.
        "src_ip": _required_ip(
            record,
            "id.orig_h"
        ),

        # Porta di origine, se disponibile.
        "src_port": _optional_integer(
            record,
            "id.orig_p",
            maximum=65535
        ),

        # IP del destinatario.
        "dst_ip": _required_ip(
            record,
            "id.resp_h"
        ),

        # Porta di destinazione, se disponibile.
        "dst_port": _optional_integer(
            record,
            "id.resp_p",
            maximum=65535
        ),

        # Protocollo: tcp, udp, icmp, ecc.
        # lower() uniforma le lettere minuscole.
        "protocol": _required_text(
            record,
            "proto"
        ).lower(),

        # Durata della comunicazione in secondi.
        "duration": _non_negative_number(
            record,
            "duration"
        ),

        # Byte registrati da Zeek nelle due direzioni.
        # Questi campi possono essere mancanti.
        "bytes_sent": _optional_integer(
            record,
            "orig_bytes"
        ),

        "bytes_received": _optional_integer(
            record,
            "resp_bytes"
        ),

        # Stato della connessione secondo Zeek.
        "connection_state": _optional_text(
            record,
            "conn_state"
        )
    }


# -------------------------------------------------------
# 3. FILE PARSING
# -------------------------------------------------------

def parse_connection_log(file_path):
    """
    Legge un file conn.log in formato JSON Lines.

    Restituisce due liste:
    - connections: record validi e normalizzati
    - errors: errori riscontrati durante la lettura
    """

    connections = []
    errors = []

    # Apriamo il file in lettura.
    # enumerate() permette di conoscere il numero
    # di ogni riga, necessario per segnalare errori.
    with open(file_path, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(
            file,
            start=1
        ):

            # Ignoriamo le righe vuote.
            if not line.strip():
                continue

            # I file Zeek possono essere JSON o TSV.
            # Il nostro parser gestisce soltanto JSON.
            #
            # Se troviamo l'intestazione #separator,
            # interrompiamo con un messaggio chiaro.
            if line.lstrip().startswith("#separator"):
                raise ValueError(
                    "Zeek TSV format detected. "
                    "Generate conn.log as JSON."
                )

            try:
                # Converte il testo JSON della riga
                # in un oggetto Python.
                record = json.loads(line)

                # Verifica e normalizza il record.
                connection = normalize_connection(
                    record
                )

                # Se non ci sono errori, aggiungiamo
                # il record alla lista dei validi.
                connections.append(connection)

            except (
                json.JSONDecodeError,
                ValueError,
                TypeError,
                OverflowError
            ) as error:

                # Un record malformato non deve
                # bloccare l'elaborazione dell'intero file.
                #
                # Registriamo il problema e il numero
                # della riga, poi passiamo alla successiva.
                errors.append(
                    f"Line {line_number}: {error}"
                )

    return connections, errors


# -------------------------------------------------------
# 4. MANUAL EXECUTION
# -------------------------------------------------------

if __name__ == "__main__":

    # Percorso del file utilizzato per i test.
    # Il programma va eseguito dalla cartella
    # principale del progetto.
    file_path = Path("sample_logs/conn.log")

    if not file_path.exists():
        raise SystemExit(
            f"File not found: {file_path}"
        )

    # Eseguiamo il parser completo.
    connections, errors = parse_connection_log(
        file_path
    )

    # Statistiche dell'elaborazione.
    print(f"Valid connections: {len(connections)}")
    print(f"Invalid connections: {len(errors)}")

    # Visualizziamo soltanto il primo record
    # per evitare di stampare migliaia di eventi.
    if connections:
        print(
            json.dumps(
                connections[0],
                indent=4
            )
        )

    # Mostriamo soltanto i primi cinque errori.
    if errors:
        print("First errors:")

        for error in errors[:5]:
            print(" -", error)
