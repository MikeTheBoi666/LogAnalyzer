
"""
Network and Host Feature Extraction.

Produce:
1. Network-level windows.
2. Host-level windows grouped by IP and direction.

La rete monitorata viene definita tramite subnet.
"""

import ipaddress

from collections import defaultdict

from backend.app.analysis.features.connection_features import (
    extract_connection_features
)


def extract_network_and_host_features(
    events,
    local_subnets,
    window_seconds=60
):
    """
    Raggruppa i log in due livelli:

    network_windows:
        Statistiche complessive della rete.

    host_windows:
        Statistiche di ciascun host locale,
        distinguendo traffico in uscita e in entrata.

    Parametri:
        events: eventi già normalizzati.
        local_subnets: subnet autorizzate e monitorate.
        window_seconds: dimensione delle finestre.

    Restituisce:
        network_windows, host_windows
    """

    if not local_subnets:
        raise ValueError(
            "At least one local subnet is required"
        )

    # Convertiamo le subnet in oggetti ip_network.
    #
    # Per esempio:
    # "192.168.1.0/24"
    #
    # strict=False permette di accettare anche
    # indirizzi con bit host impostati.
    networks = [
        ipaddress.ip_network(
            subnet,
            strict=False
        )
        for subnet in local_subnets
    ]

    # Raccoglie tutti gli eventi che coinvolgono
    # almeno un dispositivo della rete monitorata.
    relevant_events = []

    # Dizionario:
    # (host_ip, direction) -> lista di eventi.
    #
    # La direzione è relativa all'host:
    # outbound = host originatore
    # inbound  = host destinatario
    host_groups = defaultdict(list)

    for event in events:

        # Il parser precedente ha già validato
        # gli IP, ma li convertiamo qui per
        # verificare l'appartenenza alle subnet.
        src_ip = ipaddress.ip_address(
            event["src_ip"]
        )

        dst_ip = ipaddress.ip_address(
            event["dst_ip"]
        )

        # Determiniamo se gli endpoint appartengono
        # alla rete che vogliamo monitorare.
        src_local = any(
            src_ip in network
            for network in networks
        )

        dst_local = any(
            dst_ip in network
            for network in networks
        )

        # Ignoriamo le connessioni che non coinvolgono
        # nessun host della rete monitorata.
        if not src_local and not dst_local:
            continue

        # La finestra network-level contiene
        # ogni connessione una sola volta.
        relevant_events.append(event)

        # Se l'originatore è locale, aggiungiamo
        # la connessione alle statistiche outbound.
        if src_local:
            host_groups[
                (str(src_ip), "outbound")
            ].append(event)

        # Se il destinatario è locale, aggiungiamo
        # la connessione alle statistiche inbound.
        #
        # Una comunicazione tra due host interni
        # comparirà nelle statistiche di entrambi:
        # outbound per l'originatore,
        # inbound per il destinatario.
        #
        # Non duplicheremo però l'evento
        # nelle statistiche globali.
        if dst_local and dst_ip != src_ip:
            host_groups[
                (str(dst_ip), "inbound")
            ].append(event)

    # ------------------------------------------------
    # NETWORK-LEVEL AGGREGATION
    # ------------------------------------------------

    # Utilizziamo la Feature Extraction esistente.
    network_windows = extract_connection_features(
        relevant_events,
        window_seconds=window_seconds
    )

    for window in network_windows:

        # Aggiungiamo metadati per distinguere
        # queste finestre da quelle per host.
        window["analysis_scope"] = "network"
        window["host_ip"] = None
        window["traffic_direction"] = "both"

    # ------------------------------------------------
    # HOST-LEVEL AGGREGATION
    # ------------------------------------------------

    host_windows = []

    for (host_ip, direction), group in host_groups.items():

        # Calcoliamo le features separatamente
        # per ogni dispositivo e direzione.
        windows = extract_connection_features(
            group,
            window_seconds=window_seconds
        )

        for window in windows:

            # Manteniamo il riferimento al dispositivo.
            window["analysis_scope"] = "host"
            window["host_ip"] = host_ip

            # Indichiamo la direzione del traffico.
            window["traffic_direction"] = direction

            host_windows.append(window)

    # Ordiniamo cronologicamente i risultati.
    # A parità di minuto, ordiniamo per IP e direzione.
    host_windows.sort(
        key=lambda w: (
            w["window_start"],
            w["host_ip"],
            w["traffic_direction"]
        )
    )

    return network_windows, host_windows
