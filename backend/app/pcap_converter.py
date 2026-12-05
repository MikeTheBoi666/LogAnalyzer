"""Convertitore da catture Wireshark (.pcap / .pcapng) a Zeek conn.log JSON Lines."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

PCAP_EXTENSIONS = (".pcap", ".pcapng")
ZEEK_TIMEOUT_SECONDS = 90
VALID_PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4",  # pcap microsecond big-endian
    b"\xd4\xc3\xb2\xa1",  # pcap microsecond little-endian
    b"\xa1\xb2\x3c\x4d",  # pcap nanosecond big-endian
    b"\x4d\x3c\xb2\xa1",  # pcap nanosecond little-endian
    b"\x0a\x0d\x0d\x0a",  # pcapng Section Header Block
}


class ZeekUnavailableError(RuntimeError):
    """Sollevata quando l'eseguibile zeek non è disponibile nel sistema."""


def is_pcap_filename(filename: str | None) -> bool:
    """Restituisce True se il file ha estensione .pcap o .pcapng."""
    if not filename:
        return False
    return filename.lower().endswith(PCAP_EXTENSIONS)


def _validate_pcap_magic(pcap_path: Path) -> None:
    """Verifica i primi 4 byte dell'header prima di invocare Zeek."""
    with pcap_path.open("rb") as fh:
        header = fh.read(4)
    if header not in VALID_PCAP_MAGICS:
        raise ValueError(
            "Il file caricato non ha un header PCAP o PCAPNG Wireshark valido."
        )


def convert_pcap_to_zeek_jsonl(pcap_path: Path, output_jsonl_path: Path) -> int:
    """Converte un file .pcap/.pcapng in Zeek conn.log JSON Lines tramite Zeek CLI.

    Restituisce il numero di record generati in conn.log.
    """
    zeek_bin = shutil.which("zeek")
    if not zeek_bin:
        raise ZeekUnavailableError(
            "Convertitore Zeek non disponibile nel servizio backend."
        )

    resolved_pcap = pcap_path.resolve()
    resolved_output = output_jsonl_path.resolve()
    _validate_pcap_magic(resolved_pcap)

    with tempfile.TemporaryDirectory(prefix="zeek_pcap_") as work_dir:
        try:
            proc = subprocess.run(
                [zeek_bin, "-C", "-r", str(resolved_pcap), "LogAscii::use_json=T"],
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=ZEEK_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(
                "Timeout durante la conversione della cattura Wireshark con Zeek."
            ) from exc

        if proc.returncode != 0:
            raise ValueError(
                "Conversione Zeek non riuscita: file PCAP/PCAPNG corrotto o non supportato."
            )

        conn_log = Path(work_dir) / "conn.log"
        if not conn_log.is_file() or conn_log.stat().st_size == 0:
            raise ValueError(
                "Nessuna connessione IP (TCP/UDP/ICMP) rilevata nella cattura PCAP/PCAPNG."
            )

        lines = [
            line
            for line in conn_log.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
        if not lines:
            raise ValueError(
                "Nessuna connessione IP (TCP/UDP/ICMP) rilevata nella cattura PCAP/PCAPNG."
            )

        shutil.copyfile(conn_log, resolved_output)
        return len(lines)