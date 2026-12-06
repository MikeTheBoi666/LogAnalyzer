"""Incremental newline framing; independent from file/socket/Zeek transport."""
import json
from backend.app.analysis.parsers.connection_parser import normalize_connection


def decode_line(line):
    """Use exactly the batch normalization; empty lines are ignored."""
    if not line.strip():
        return None
    if line.lstrip().startswith(b'#separator'):
        raise ValueError('Zeek TSV format detected; JSON Lines required')
    return normalize_connection(json.loads(line.decode('utf-8')))


class StreamReader:
    """Yield (event, error); hold only an unfinished bounded line.

    Oversized lines are discarded until the next newline. EOF is explicit;
    an incomplete line is never parsed merely because a chunk ended.
    """
    def __init__(self, max_line_bytes=1024*1024):
        if type(max_line_bytes) is not int or max_line_bytes <= 0:
            raise ValueError('max_line_bytes must be a positive integer')
        self.max_line_bytes = max_line_bytes
        self._pending = bytearray()
        self._discard = False
        self._finished = False

    def _decode(self, line):
        try:
            event = decode_line(line)
            if event is not None:
                yield event, None
        except (ValueError, TypeError, OverflowError) as exc:
            yield None, str(exc)

    def feed(self, chunk):
        if self._finished:
            raise RuntimeError('Reader already finished')
        if not isinstance(chunk, bytes):
            raise TypeError('Expected bytes')
        # Do not split a potentially large chunk into a second list of lines.
        start = 0
        while start < len(chunk):
            end = chunk.find(b'\n', start)
            terminated = end != -1
            stop = end if terminated else len(chunk)
            if not self._discard:
                if len(self._pending) + stop - start > self.max_line_bytes:
                    self._pending.clear()
                    self._discard = True
                    yield None, 'Line exceeds maximum size'
                else:
                    self._pending.extend(chunk[start:stop])
            if terminated:
                if not self._discard:
                    yield from self._decode(bytes(self._pending))
                self._pending.clear()
                self._discard = False
            start = stop + 1

    def finish(self):
        if self._finished:
            return
        self._finished = True
        if self._pending and not self._discard:
            yield from self._decode(bytes(self._pending))
        self._pending.clear()
        self._discard = False
