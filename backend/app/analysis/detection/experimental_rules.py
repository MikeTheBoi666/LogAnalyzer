"""Optional BR-004, with the frozen development thresholds.

Only network and host-outbound profiles were evaluated. No port exemption.
"""


def detect_br004(windows):
    alerts = []
    for w in windows:
        tcp = w['tcp_connection_count']
        observed = w['tcp_state_observed_count']
        ratio = w['failed_connection_ratio']
        if not (tcp > 0 and observed >= 10 and observed / tcp >= .8 and ratio is not None and ratio >= .8):
            continue
        alerts.append({
            **{n: w.get(n) for n in ('analysis_scope', 'host_ip', 'traffic_direction', 'window_start', 'window_end')},
            'rule_id': 'BR-004', 'type': 'high_failed_connection_ratio',
            'detection_method': 'behavioral_rule', 'severity': 'low',
            'target_ip': None, 'observed_value': ratio, 'threshold': .8,
            'tcp_connection_count': tcp, 'tcp_state_observed_count': observed,
            'failed_tcp_count': w['failed_tcp_count'], 'minimum_observations': 10,
            'minimum_state_coverage': .8,
            'reason': 'High observed ratio of unsuccessful TCP connection attempts; legitimate services or capture limitations may also cause this pattern.'
        })
    return alerts
