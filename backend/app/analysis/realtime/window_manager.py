"""UTC event-time windows closed by a caller-provided monotonic-progress clock."""
from datetime import datetime
from math import isfinite


class WindowManager:
    """Keep only open buckets, with explicit late/future/overflow policy.

    now is epoch seconds, nondecreasing. A window [start,end) is sealed
    once now >= end + allowed_lateness. No empty windows are materialized.
    Single owner only: caller serializes all ingestion and ticks.
    """
    WINDOW_SECONDS = 60

    def __init__(self, allowed_lateness=1.0, future_tolerance=1.0,
                 max_buffered_events=20000):
        if not all(type(v) in (float,int) and isfinite(v) and v >= 0
                   for v in (allowed_lateness, future_tolerance)):
            raise ValueError('Tolerances must be finite and nonnegative')
        if type(max_buffered_events) is not int or max_buffered_events <= 0:
            raise ValueError('max_buffered_events must be a positive integer')
        self.allowed_lateness = float(allowed_lateness)
        self.future_tolerance = float(future_tolerance)
        self.max_buffered_events = max_buffered_events
        self._now = None
        self._buckets = {}
        self.buffered_events = 0
        self.peak_buffered_events = 0

    @property
    def open_windows(self):
        return len(self._buckets)

    def advance(self, now):
        if type(now) not in (int,float) or not isfinite(now) or now < 0:
            raise ValueError('Clock must be finite epoch seconds')
        if self._now is not None and now < self._now:
            raise ValueError('Clock cannot move backwards')
        self._now = now
        closed = []
        for start in sorted(self._buckets):
            end = start + self.WINDOW_SECONDS
            if now < end + self.allowed_lateness:
                break
            events = self._buckets.pop(start)
            self.buffered_events -= len(events)
            closed.append((start, end, events))
        return closed

    def add(self, event):
        """Return accepted/late/future; overflow fails explicitly (no silent loss)."""
        if self._now is None:
            raise RuntimeError('Advance clock before ingestion')
        if event.get('source_type') != 'connection':
            raise ValueError('Expected normalized connection')
        ts = datetime.fromisoformat(event['timestamp'])
        if ts.tzinfo is None:
            raise ValueError('Timestamp requires timezone')
        seconds = ts.timestamp()
        start = (int(seconds) // self.WINDOW_SECONDS) * self.WINDOW_SECONDS
        if self._now >= start + self.WINDOW_SECONDS + self.allowed_lateness:
            return 'late'
        if seconds > self._now + self.future_tolerance:
            return 'future'
        if self.buffered_events >= self.max_buffered_events:
            raise BufferError('Realtime window buffer exhausted; session must fail explicitly')
        self._buckets.setdefault(start, []).append(event)
        self.buffered_events += 1
        self.peak_buffered_events = max(self.peak_buffered_events, self.buffered_events)
        return 'accepted'
