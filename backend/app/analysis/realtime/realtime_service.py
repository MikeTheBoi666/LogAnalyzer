"""Incremental hybrid detection using the existing calibrated v3 runtime."""
import ipaddress
from pathlib import Path

from backend.app.analysis.detection.isolation_forest_v3 import (
    load_calibration, load_calibrated_model, detect_v3_anomalies,
)
from backend.app.analysis.detection.behavioral import detect_behavioral_anomalies
from backend.app.analysis.detection.experimental_rules import detect_br004
from backend.app.analysis.detection.hybrid import correlate_alerts
from backend.app.analysis.features.network_features import extract_network_and_host_features
from .stream_reader import StreamReader
from .window_manager import WindowManager


class RealtimeService:
    """A session owned by one caller; results returned once, not retained.

    Models are loaded once, from trusted local artifacts. Call tick even
    during idle periods. No database/API/Zeek process dependency here.
    On an unhandled processing error discard the session and report failure.
    """
    def __init__(self, local_subnets, model_dir='backend/models', *,
                 enable_br004=False, allowed_lateness=1.0,
                 max_buffered_events=20000):
        if isinstance(local_subnets, str) or not local_subnets:
            raise ValueError('At least one subnet is required')
        self.subnets = [str(ipaddress.ip_network(s, strict=False)) for s in local_subnets]
        if type(enable_br004) is not bool:
            raise ValueError('enable_br004 must be boolean')
        self.enable_br004 = enable_br004
        config = load_calibration(Path(model_dir))
        self.models = {p: load_calibrated_model(model_dir, p, config)
                       for p in ('host-outbound','network')}
        self.reader = StreamReader()
        self.windows = WindowManager(allowed_lateness=allowed_lateness,
                                     max_buffered_events=max_buffered_events)
        self.counts = dict(valid_events=0, invalid_rows=0, accepted=0,
                           late=0, future=0, processed_events=0,
                           closed_windows=0, hybrid_events=0)
        self.last_error = None
        self.failed = False

    def _check(self):
        if self.failed:
            raise RuntimeError('Realtime session failed; start a new session')

    def _process(self, start, end, events):
        network, hosts = extract_network_and_host_features(events, self.subnets, window_seconds=60)
        outbound = [w for w in hosts if w['traffic_direction'] == 'outbound']
        ml, statistics = [], {}
        for profile, rows in (('host-outbound',outbound),('network',network)):
            result = detect_v3_anomalies(rows, *self.models[profile])
            ml.extend(result['alerts'])
            statistics[profile] = dict(input_windows=len(rows), analyzed_windows=result['analyzed_windows'],
                                       skipped_windows=len(result['skipped_windows']), alerts=len(result['alerts']))
        rules = detect_behavioral_anomalies(network) + detect_behavioral_anomalies(hosts)
        if self.enable_br004:
            rules.extend(detect_br004(network + outbound))
        alerts = correlate_alerts(ml, rules)
        self.counts['processed_events'] += len(events)
        self.counts['closed_windows'] += 1
        self.counts['hybrid_events'] += len(alerts)
        return dict(window_start_epoch=start, window_end_epoch=end,
                    event_count=len(events), ml_statistics=statistics,
                    network_windows=len(network), host_windows=len(hosts),
                    behavioral_alerts=len(rules), alerts=alerts)

    def tick(self, now):
        self._check()
        try:
            return [self._process(*bucket) for bucket in self.windows.advance(now)]
        except Exception:
            self.failed = True
            raise

    def _consume(self, records):
        try:
            for event, error in records:
                if error is not None:
                    self.counts['invalid_rows'] += 1
                    self.last_error = error
                else:
                    self.counts['valid_events'] += 1
                    self.counts[self.windows.add(event)] += 1
        except Exception:
            self.failed = True
            raise

    def ingest(self, chunk, now):
        """Accept raw bytes with their arrival clock; close due windows first."""
        results = self.tick(now)
        self._consume(self.reader.feed(chunk))
        return results

    def finish_input(self, now):
        """Explicit EOF; still wait for normal window deadlines via tick."""
        results = self.tick(now)
        self._consume(self.reader.finish())
        return results

    def statistics(self):
        return {**self.counts, 'buffered_events':self.windows.buffered_events,
                'peak_buffered_events':self.windows.peak_buffered_events,
                'open_windows':self.windows.open_windows, 'failed':self.failed}
