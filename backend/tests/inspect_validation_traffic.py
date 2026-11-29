
from collections import Counter, defaultdict
from datetime import datetime, timezone

from backend.app.analysis.parsers.connection_parser import (
    parse_connection_log
)


# File utilizzato nella validazione.
LOG_FILE = "sample_logs/home_validation_conn.log"

# Host che ha generato i cinque alert.
HOST_IP = "192.168.1.2"

# Periodo interessato dagli alert, in UTC.
START = datetime.fromisoformat(
    "2026-11-29T15:34:00+00:00"
)

END = datetime.fromisoformat(
    "2026-11-29T15:39:00+00:00"
)


def main():

    # Leggiamo tutti gli eventi normalizzati.
    events, errors = parse_connection_log(
        LOG_FILE
    )

    # Raggruppiamo per minuto soltanto
    # le connessioni originate dall'host
    # che ha generato gli alert.
    windows = defaultdict(list)

    for event in events:

        if event["src_ip"] != HOST_IP:
            continue

        timestamp = datetime.fromisoformat(
            event["timestamp"]
        ).astimezone(timezone.utc)

        # Escludiamo gli eventi fuori dal periodo.
        if not START <= timestamp < END:
            continue

        # Allineiamo il timestamp al minuto.
        minute = timestamp.replace(
            second=0,
            microsecond=0
        )

        windows[minute].append(event)

    # Analizziamo ogni finestra separatamente.
    for minute in sorted(windows):

        connections = windows[minute]

        # Destinazioni più contattate.
        destinations = Counter(
            e["dst_ip"]
            for e in connections
        )

        # Porte più utilizzate.
        ports = Counter(
            e.get("dst_port")
            for e in connections
            if e.get("dst_port") is not None
        )

        # Protocolli osservati.
        protocols = Counter(
            e.get("protocol", "unknown")
            for e in connections
        )

        # Stati delle connessioni Zeek.
        states = Counter(
            e.get("conn_state", "unknown")
            for e in connections
        )

        print("\n" + "=" * 50)
        print("WINDOW:", minute.isoformat())
        print("HOST:", HOST_IP)
        print("CONNECTIONS:", len(connections))

        print("\nTOP DESTINATION IPs:")
        for ip, count in destinations.most_common(10):
            print(f"  {ip}: {count}")

        print("\nTOP DESTINATION PORTS:")
        for port, count in ports.most_common(10):
            print(f"  Port {port}: {count}")

        print("\nPROTOCOLS:")
        for proto, count in protocols.items():
            print(f"  {proto}: {count}")

        print("\nCONNECTION STATES:")
        for state, count in states.items():
            print(f"  {state}: {count}")

    print("\nInvalid rows:", len(errors))


if __name__ == "__main__":
    main()
