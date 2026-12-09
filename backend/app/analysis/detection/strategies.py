"""Interchangeable ML strategies and shared hybrid detection context."""
from abc import ABC, abstractmethod
from pathlib import Path

from .isolation_forest import load_model, detect_ml_anomalies
from .isolation_forest_v3 import load_calibration, load_calibrated_model, detect_v3_anomalies
from .behavioral import detect_behavioral_anomalies
from .experimental_rules import detect_br004
from .hybrid import correlate_alerts

PROFILES = ('host-outbound', 'network')


class DetectionStrategy(ABC):
    """Both versions return the same alerts/analyzed/skipped result contract."""

    @abstractmethod
    def detect(self, profile, windows):
        """Score windows belonging to one profile."""


class LegacyDetection(DetectionStrategy):
    def __init__(self, model_dir):
        self.models = {}
        for profile in PROFILES:
            path = Path(model_dir) / ('host_outbound_iforest.joblib' if profile == 'host-outbound' else 'network_iforest.joblib')
            if not path.is_file():
                raise FileNotFoundError(f'Required model not found: {path}')
            bundle = load_model(path)
            if bundle.get('analysis_scope') != profile:
                raise ValueError(f'Wrong model scope for {path}: expected {profile}')
            self.models[profile] = bundle

    def detect(self, profile, windows):
        if not windows:
            return {'alerts': [], 'analyzed_windows': 0, 'skipped_windows': []}
        return detect_ml_anomalies(windows, self.models[profile])


class CalibratedDetection(DetectionStrategy):
    def __init__(self, model_dir):
        config = load_calibration(Path(model_dir))
        self.models = {p: load_calibrated_model(model_dir, p, config) for p in PROFILES}

    def detect(self, profile, windows):
        return detect_v3_anomalies(windows, *self.models[profile])


def create_detection_strategy(mode, model_dir):
    """Simple factory; never silently fall back to another model version."""
    implementations = {'v1': LegacyDetection, 'v3': CalibratedDetection}
    if mode not in implementations:
        raise ValueError('LOG_ANALYZER_ML_MODE must be v1 or v3')
    return implementations[mode](model_dir)


class HybridDetector:
    """Context shared by batch and incremental analysis; no I/O or training."""

    def __init__(self, strategy: DetectionStrategy, enable_br004=False):
        if type(enable_br004) is not bool:
            raise ValueError('enable_br004 must be a boolean')
        self.strategy = strategy
        self.enable_br004 = enable_br004

    def evaluate(self, network, hosts):
        outbound = [w for w in hosts if w['traffic_direction'] == 'outbound']
        ml, statistics = [], {}
        for profile, rows in zip(PROFILES, (outbound, network)):
            result = self.strategy.detect(profile, rows)
            ml.extend(result['alerts'])
            statistics[profile] = dict(input_windows=len(rows), analyzed_windows=result['analyzed_windows'],
                                       skipped_windows=len(result['skipped_windows']), alerts=len(result['alerts']))
        rules = detect_behavioral_anomalies(network) + detect_behavioral_anomalies(hosts)
        if self.enable_br004:
            rules.extend(detect_br004(network + outbound))
        return dict(ml_statistics=statistics, ml_alerts=len(ml), behavioral_alerts=len(rules),
                    host_outbound_windows=len(outbound), alerts=correlate_alerts(ml, rules))
