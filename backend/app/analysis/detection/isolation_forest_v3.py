"""Runtime v3 inference: frozen experimental preprocessing and thresholds.

No dependency on training or validation modules. Load trusted local artifacts only.
"""
from hashlib import sha256
from io import BytesIO
import json
import os
from math import isfinite
from pathlib import Path

import joblib
import sklearn

from backend.app.analysis.features.extended_features import CANDIDATE_FEATURE_NAMES
from backend.app.analysis.detection.isolation_forest import FEATURE_NAMES

SCHEMA = 'experimental-iforest-v3-1'
CALIBRATION_SCHEMA = 'iforest-v3-calibration-1'
DEVELOPMENT_SCHEMA = 'iforest-v3-development-1'
CORE = (*CANDIDATE_FEATURE_NAMES[:5], 'destination_concentration')
FEATURE_SETS = {'core': CORE, 'extended': CANDIDATE_FEATURE_NAMES}
PROFILES = {'host-outbound': ('host_outbound_iforest_v3_core.joblib', 'core'),
            'network': ('network_iforest_v3_extended.joblib', 'extended')}
DEVELOPMENT_PROFILES = {**PROFILES,
                        'host-outbound': ('host_outbound_iforest_v3_extended.joblib', 'extended')}


def eligible_window(window):
    """Same common eligibility predicate as the offline v3 experiment."""
    count = window.get('connection_count')
    observed = window.get('dst_port_observed_count')
    return (all(type(window.get(n)) is int and window[n] >= 0 for n in FEATURE_NAMES)
            and type(observed) is int and observed == count)


def value(row, name):
    """An absent key is a schema error; None denotes missing observations."""
    v = row[name]
    if v is None:
        return None
    if type(v) not in (int, float) or not isfinite(v) or v < 0:
        raise ValueError(f'Invalid feature {name}: {v!r}')
    return float(v)


def transform(rows, prep):
    """Exactly the frozen offline transformation, including mask order."""
    result = []
    for row in rows:
        values = {n: value(row, n) for n in prep['features']}
        result.append([prep['medians'][n] if values[n] is None else values[n]
                       for n in prep['features']] +
                      [float(values[n] is None) for n in prep['missing_indicators']])
    return result


def load_calibrated_model(model_dir, profile, config):
    """Validate the model digest BEFORE loading the trusted joblib artifact."""
    schema = config.get('schema')
    if schema not in (CALIBRATION_SCHEMA, DEVELOPMENT_SCHEMA):
        raise ValueError('Invalid v3 threshold schema')
    profiles = DEVELOPMENT_PROFILES if schema == DEVELOPMENT_SCHEMA else PROFILES
    filename, variant = profiles[profile]
    path = Path(model_dir) / filename
    data = path.read_bytes()
    digest = sha256(data).hexdigest()
    record = config['thresholds'][f'{profile}/{variant}']
    threshold = record['threshold']
    if record['model_sha256'] != digest:
        raise ValueError(f'Calibration/model SHA256 mismatch: {path}')
    if type(threshold) not in (int, float) or not isfinite(threshold):
        raise ValueError('Invalid v3 calibration threshold')
    bundle = joblib.load(BytesIO(data))
    if (not isinstance(bundle, dict) or bundle.get('schema') != SCHEMA or
            bundle.get('profile') != profile or bundle.get('variant') != variant or
            bundle.get('window_seconds') != 60 or
            bundle.get('sklearn_version') != sklearn.__version__):
        raise ValueError(f'Invalid v3 model metadata: {path}')
    prep = bundle['preprocessor']
    names = list(FEATURE_SETS[variant])
    indicators = prep['missing_indicators']
    missing = prep['training_missing']
    expected_indicators = [n for n in names if missing[n]] if variant == 'extended' else []
    if (prep['features'] != names or indicators != expected_indicators or
            set(prep['medians']) != set(names) or
            any(type(v) not in (int, float) or not isfinite(v) or v < 0
                for v in prep['medians'].values()) or
            prep['vector_order'] != names + [f'{n}__missing' for n in indicators] or
            bundle['model'].n_features_in_ != len(prep['vector_order'])):
        raise ValueError(f'Invalid v3 feature order/preprocessing: {path}')
    # Identity incorporates both model and threshold, for persistence/deduplication.
    identity = sha256(f'{digest}:{float(threshold).hex()}'.encode()).hexdigest()
    source = 'development' if schema == DEVELOPMENT_SCHEMA else 'calibrated'
    return bundle, float(threshold), digest, f'iforest-v3-{variant}-{source}-{identity}'


def load_calibration(model_dir):
    selection = os.getenv('LOG_ANALYZER_V3_CONFIG', 'baseline')
    choices = {
        'baseline': ('iforest_v3_calibration.json', CALIBRATION_SCHEMA),
        'development': ('iforest_v3_development.json', DEVELOPMENT_SCHEMA),
    }
    if selection not in choices:
        raise ValueError('LOG_ANALYZER_V3_CONFIG must be baseline or development')
    filename, schema = choices[selection]
    path = Path(model_dir) / filename
    config = json.loads(path.read_text(encoding='utf-8-sig'))
    if config.get('schema') != schema:
        raise ValueError('Invalid v3 threshold schema')
    return config


def detect_v3_anomalies(windows, bundle, threshold, digest, version):
    """Return the same detector contract as v1; preserve raw signed score.

    anomaly_score is the positive excess over the calibrated threshold;
    raw_anomaly_score = -decision_function, as used in offline evaluation.
    """
    usable, skipped = [], []
    profile = bundle['profile']
    for i, w in enumerate(windows):
        if profile == 'network':
            matches = w.get('analysis_scope') == 'network' and w.get('traffic_direction') == 'both' and w.get('host_ip') is None
        else:
            matches = w.get('analysis_scope') == 'host' and w.get('traffic_direction') == 'outbound' and bool(w.get('host_ip'))
        if not matches:
            raise ValueError('Window does not match v3 model profile')
        if eligible_window(w):
            usable.append(w)
        else:
            skipped.append({'index': i, 'reason': 'Incomplete legacy feature/port coverage'})
    prep = bundle['preprocessor']
    vectors = transform(usable, prep)
    scores = [-float(x) for x in bundle['model'].decision_function(vectors)] if vectors else []
    if len(scores) != len(usable) or not all(isfinite(x) for x in scores):
        raise ValueError('Invalid v3 scores')
    alerts = []
    for w, vector, score in zip(usable, vectors, scores):
        if score <= threshold:
            continue
        alerts.append({
            **{n: w.get(n) for n in ('analysis_scope', 'host_ip', 'traffic_direction', 'window_start', 'window_end')},
            'type': 'statistical_anomaly', 'detection_method': 'isolation_forest',
            'model_version': version, 'model_sha256': digest, 'model_variant': bundle['variant'],
            'anomaly_score': score - threshold, 'raw_anomaly_score': score,
            'decision_score': -score, 'calibrated_threshold': threshold,
            'features_used': dict(zip(prep['vector_order'], vector)),
            'imputed_features': [n for n in prep['features'] if w[n] is None],
            'reason': 'Connection pattern exceeds the calibrated Isolation Forest threshold; further investigation required.'
        })
    return {'alerts': alerts, 'analyzed_windows': len(usable), 'skipped_windows': skipped}
