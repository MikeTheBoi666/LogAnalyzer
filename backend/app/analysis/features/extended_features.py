"""Statistiche candidate per v3. Non cambia lo schema ML di v1/v2."""

from collections import Counter, defaultdict
from statistics import mean, pstdev

# Stati TCP riconosciuti da Zeek. OTH/SHR/RSTRH non danno evidenza
# sufficiente sul tentativo iniziale: non entrano nel denominatore.
TCP_CLASSIFIABLE_STATES = frozenset({
    "S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "SH"
})
FAILED_TCP_STATES = frozenset({"S0", "REJ", "RSTOS0", "SH"})

# Ordine candidato, non ancora utilizzato da alcun modello salvato.
CANDIDATE_FEATURE_NAMES = (
    "connection_count", "unique_dst_ips", "unique_dst_ports",
    "max_unique_ports_single_dst_ip", "max_unique_dst_ips_single_port",
    "failed_connection_ratio", "syn_only_ratio", "mean_duration",
    "std_duration", "mean_bytes_sent", "mean_bytes_received",
    "bytes_sent_received_ratio", "destination_concentration",
    "interarrival_time_mean", "interarrival_time_std",
)


class ExtendedWindowStats:
    """Accumulatori locali a una finestra; nessuno stato condiviso tra host."""

    def __init__(self):
        self.destinations = Counter()
        self.horizontal_groups = defaultdict(set)
        self.horizontal_observed = 0
        self.tcp_count = 0
        self.tcp_state_count = 0
        self.failed_tcp = 0
        self.syn_only = 0
        self.durations = []
        self.pair_count = 0
        self.pair_sent = 0
        self.pair_received = 0
        self.times = []

    def observe(self, event, timestamp):
        """Riceve un evento normalizzato e il timestamp UTC già validato."""
        src = event.get("src_ip")
        dst = event.get("dst_ip")
        port = event.get("dst_port")
        protocol = event.get("protocol")

        if dst is not None:
            self.destinations[dst] += 1

        # Una scansione orizzontale deve avere la stessa sorgente,
        # lo stesso protocollo e la stessa porta di destinazione.
        # Non uniamo sorgenti differenti a livello network.
        if src is not None and dst is not None and port is not None and protocol in ("tcp", "udp"):
            self.horizontal_groups[(src, protocol, port)].add(dst)
            self.horizontal_observed += 1

        if protocol == "tcp":
            self.tcp_count += 1
            state = event.get("connection_state") or event.get("conn_state")
            if isinstance(state, str) and state in TCP_CLASSIFIABLE_STATES:
                self.tcp_state_count += 1
                self.failed_tcp += int(state in FAILED_TCP_STATES)
                # S0 = tentativo senza risposta osservata. È una proxy,
                # non una verifica dei singoli flag dei pacchetti TCP.
                self.syn_only += int(state == "S0")

        if event.get("duration") is not None:
            self.durations.append(event["duration"])

        sent, received = event.get("bytes_sent"), event.get("bytes_received")
        # Rapporto soltanto sulle coppie di misure complete.
        if sent is not None and received is not None:
            self.pair_count += 1
            self.pair_sent += sent
            self.pair_received += received

        self.times.append(timestamp)

    def finalize(self, legacy):
        """Restituisce nuove feature e contatori di copertura JSON-safe."""
        if self.horizontal_groups:
            top = max(self.horizontal_groups, key=lambda k: (len(self.horizontal_groups[k]), k))
            max_targets = len(self.horizontal_groups[top])
            src, protocol, port = top
        else:
            max_targets = src = protocol = port = None

        times = sorted(self.times)
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        dst_count = sum(self.destinations.values())
        sent_count = legacy["bytes_sent_observed_count"]
        received_count = legacy["bytes_received_observed_count"]

        return {
            "max_unique_dst_ips_single_port": max_targets,
            "max_horizontal_src_ip": src,
            "max_horizontal_protocol": protocol,
            "max_horizontal_dst_port": port,
            "horizontal_observed_count": self.horizontal_observed,
            "tcp_connection_count": self.tcp_count,
            "tcp_state_observed_count": self.tcp_state_count,
            "failed_tcp_count": self.failed_tcp,
            "syn_only_count": self.syn_only,
            "failed_connection_ratio": self.failed_tcp / self.tcp_state_count if self.tcp_state_count else None,
            "syn_only_ratio": self.syn_only / self.tcp_state_count if self.tcp_state_count else None,
            # Deviazione standard della popolazione osservata; una sola durata => 0.
            "std_duration": pstdev(self.durations) if self.durations else None,
            "mean_bytes_sent": legacy["total_bytes_sent"] / sent_count if sent_count else None,
            "mean_bytes_received": legacy["total_bytes_received"] / received_count if received_count else None,
            # Pseudoconteggio di un byte per mantenere finito il rapporto
            # anche con zero byte ricevuti; assenza di misure => None.
            "bytes_sent_received_ratio": (self.pair_sent + 1) / (self.pair_received + 1) if self.pair_count else None,
            "byte_pair_observed_count": self.pair_count,
            "destination_concentration": max(self.destinations.values()) / dst_count if dst_count else None,
            "destination_ip_observed_count": dst_count,
            "interarrival_time_mean": mean(gaps) if gaps else None,
            # Due intervalli minimi per stimare la variabilità (3 eventi).
            "interarrival_time_std": pstdev(gaps) if len(gaps) >= 2 else None,
            "interarrival_observed_count": len(gaps),
        }
