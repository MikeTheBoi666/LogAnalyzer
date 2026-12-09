"""Batch facade: normalize, aggregate and run the shared hybrid detector."""
import os
from pathlib import Path

from backend.app.analysis.parsers.connection_parser import parse_connection_log
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.app.analysis.detection.strategies import HybridDetector, create_detection_strategy


def analyze_network_log(file_path, local_subnets, model_dir='backend/models', *,
                        ml_mode=None, enable_br004=None):
    """Return the existing JSON-serializable analysis contract."""
    ml_mode = os.getenv('LOG_ANALYZER_ML_MODE', 'v1') if ml_mode is None else ml_mode
    if ml_mode not in ('v1', 'v3'):
        raise ValueError('LOG_ANALYZER_ML_MODE must be v1 or v3')
    if enable_br004 is None:
        setting = os.getenv('LOG_ANALYZER_BR004', '0')
        if setting not in ('0', '1'):
            raise ValueError('LOG_ANALYZER_BR004 must be 0 or 1')
        enable_br004 = setting == '1'
    if type(enable_br004) is not bool:
        raise ValueError('enable_br004 must be a boolean')
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f'Log file not found: {path}')
    if not local_subnets:
        raise ValueError('At least one local subnet is required')
    events, errors = parse_connection_log(path)
    network, hosts = extract_network_and_host_features(events, local_subnets=local_subnets, window_seconds=60)
    if not network:
        raise ValueError('No traffic found for the selected subnets')
    result = HybridDetector(create_detection_strategy(ml_mode, model_dir), enable_br004).evaluate(network, hosts)
    alerts = result['alerts']
    summary = dict(valid_events=len(events), invalid_rows=len(errors), network_windows=len(network),
                   host_windows=len(hosts), host_outbound_windows=result['host_outbound_windows'],
                   ml_alerts=result['ml_alerts'], behavioral_alerts=result['behavioral_alerts'],
                   hybrid_events=len(alerts), correlated_alert_references=sum(a['alert_count'] for a in alerts))
    return dict(status='completed', summary=summary, ml_statistics=result['ml_statistics'], alerts=alerts, logs=events)
