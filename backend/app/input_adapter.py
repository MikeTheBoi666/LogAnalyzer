"""Adapt capture formats to the JSONL file interface of the analysis layer."""
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Callable

from .pcap_converter import is_pcap_filename


class LogInput(ABC):
    @abstractmethod
    def prepare(self, source: Path) -> Path:
        """Return a Zeek JSONL path; caller owns temporary file cleanup."""


class JsonlInput(LogInput):
    def prepare(self, source: Path) -> Path:
        return source


class PcapInputAdapter(LogInput):
    def __init__(self, converter: Callable[[Path, Path], int], output: Path):
        self.converter = converter
        self.output = output

    def prepare(self, source: Path) -> Path:
        self.converter(source, self.output)
        return self.output


def select_log_input(filename, converted_path, converter):
    if not is_pcap_filename(filename):
        return JsonlInput()
    if converted_path is None:
        raise ValueError('Missing temporary conversion destination')
    return PcapInputAdapter(converter, converted_path)
