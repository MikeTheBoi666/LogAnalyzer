"""Evaluate frozen v1/v2 models and behavioral rules on converted IoT-23.
No training, threshold tuning or changes to the production API/models.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import ipaddress
import json
import math
from pathlib import Path


def start_utc(ts):
    """Use epoch-aligned 60-second windows, like network feature extraction."""
    return datetime.fromtimestamp(math.floor(float(ts) / 60) * 60,
                                  timezone.utc).isoformat(timespec='seconds')


def window_key(row):
    """Distinguish network windows from each local outbound host."""
    t = datetime.fromisoformat(row['window_start'].replace('Z', '+00:00'))
    if t.utcoffset() is None or t.second or t.microsecond:
        raise ValueError('Expected timezone-aware minute-aligned window_start')
    return (row['analysis_scope'], row.get('host_ip'),
            row['traffic_direction'], t.astimezone(timezone.utc).isoformat(timespec='seconds'))


def load_aligned_labels(log_path, labels_path):
    """Check every sidecar record against the converted JSON Lines record."""
    labels = json.loads(Path(labels_path).read_text(encoding='utf-8-sig'))
    if not isinstance(labels, list) or not labels:
        raise ValueError('Expected nonempty flow_labels.json array')
    with Path(log_path).open(encoding='utf-8-sig') as f:
        rows = [json.loads(line) for line in f if line.strip()]
    if len(rows) != len(labels):
        raise ValueError('Number of converted rows and labels differs')
    for i, (row, label) in enumerate(zip(rows, labels), 1):
        expected = (i, row['uid'], float(row['ts']), row['id.orig_h'], row['id.resp_h'])
        actual = (label['output_line'], label['uid'], float(label['ts']), label['src_ip'], label['dst_ip'])
        if actual != expected:
            raise ValueError(f'Label/log alignment mismatch at record {i}')
        if label['label'] not in {'benign', 'malicious', 'unknown'}:
            raise ValueError(f'Unexpected label at record {i}')
    return labels


def aggregate_labels(labels, subnets):
    """Network: any local endpoint. Host outbound: local originator.
    Count an internal connection once in network scope. A positive label
    takes precedence over unknown; negative requires all flows benign.
    """
    networks = [ipaddress.ip_network(s, strict=False) for s in subnets]
    def local(value):
        address = ipaddress.ip_address(value)
        return any(address.version == n.version and address in n for n in networks)
    groups = defaultdict(Counter)
    for row in labels:
        src, dst = row['src_ip'], row['dst_ip']
        src_local, dst_local = local(src), local(dst)
        if not (src_local or dst_local):
            continue
        start = start_utc(row['ts'])
        groups[('network', None, 'both', start)][row['label']] += 1
        if src_local:
            groups[('host', src, 'outbound', start)][row['label']] += 1
    return dict(groups)


def ground_truth(counts):
    if counts['malicious']:
        return True
    if counts['unknown']:
        return None
    if counts['benign']:
        return False
    raise ValueError('Empty label group')


def check_alignment(windows, groups):
    """Fail rather than silently compare different event populations."""
    observed = {}
    for window in windows:
        key = window_key(window)
        if key in observed:
            raise ValueError(f'Duplicate feature window: {key}')
        observed[key] = window['connection_count']
    if set(observed) != set(groups):
        raise ValueError(f'Feature/label window mismatch: {len(set(groups)-set(observed))} missing, '
                         f'{len(set(observed)-set(groups))} extra')
    for key, counts in groups.items():
        if observed[key] != sum(counts.values()):
            raise ValueError(f'Feature/label connection count mismatch: {key}')


def metrics(truth, predicted):
    """None denotes an undefined metric; F1 uses the confusion counts."""
    tp = sum(v and k in predicted for k, v in truth.items())
    fp = sum(not v and k in predicted for k, v in truth.items())
    fn = sum(v and k not in predicted for k, v in truth.items())
    tn = sum(not v and k not in predicted for k, v in truth.items())
    def div(a, b): return a / b if b else None
    return {'TP': tp, 'FP': fp, 'FN': fn, 'TN': tn,
            'precision': div(tp, tp+fp), 'recall': div(tp, tp+fn),
            'f1': div(2*tp, 2*tp+fp+fn), 'false_positive_rate': div(fp, fp+tn)}


def compare_scope(groups, eligible, behavioral, v1, v2, calibrated):
    """Compare all methods on the identical, labeled and ML-eligible subset.
    Report excluded classes explicitly; report rules also on all labeled windows.
    """
    truth = {k: ground_truth(c) for k, c in groups.items()}
    labeled = {k: v for k, v in truth.items() if v is not None}
    common = {k: v for k, v in labeled.items() if k in eligible}
    methods = {'behavioral_rule': behavioral, 'isolation_forest_v1': v1,
               'isolation_forest_v2': v2, 'isolation_forest_v2_calibrated': calibrated,
               'hybrid_union_v1': behavioral | v1, 'hybrid_union_v2': behavioral | v2,
               'hybrid_union_v2_calibrated': behavioral | calibrated,
               'both_detectors_v2_calibrated': behavioral & calibrated}
    return {'coverage': {'total_windows': len(truth), 'unknown_windows': len(truth)-len(labeled),
                         'labeled_windows': len(labeled), 'evaluated_windows': len(common),
                         'evaluated_positive': sum(common.values()),
                         'evaluated_negative': len(common)-sum(common.values()),
                         'excluded_ml_positive': sum(v for k,v in labeled.items() if k not in eligible),
                         'excluded_ml_negative': sum(not v for k,v in labeled.items() if k not in eligible)},
            'metrics': {name: metrics(common, flags) for name, flags in methods.items()},
            'behavioral_all_labeled': metrics(labeled, behavioral)}


def evaluate(args):
    # Use the real parser/extractor and previously verified calibration code.
    from backend.app.analysis.parsers.connection_parser import parse_connection_log
    from backend.app.analysis.features.network_features import extract_network_and_host_features
    from backend.app.analysis.detection.behavioral import detect_behavioral_anomalies
    from backend.app.analysis.detection.isolation_forest import load_model, detect_ml_anomalies
    from backend.validation.calibrate_iforest_v2 import score_windows, sha256_file, FEATURE_NAMES

    labels = load_aligned_labels(args.input, args.labels)
    groups = aggregate_labels(labels, args.subnet)
    events, errors = parse_connection_log(args.input)
    if errors or len(events) != len(labels):
        raise ValueError(f'Parser/labels mismatch: {len(events)} valid, {len(errors)} invalid, {len(labels)} labels; inspect parser before evaluation')
    network, hosts = extract_network_and_host_features(events, local_subnets=args.subnet, window_seconds=60)
    outbound = [w for w in hosts if w['traffic_direction'] == 'outbound']
    check_alignment(list(network)+outbound, groups)
    config = json.loads(args.config.read_text(encoding='utf-8'))
    if config.get('schema_version') != 1 or tuple(config.get('feature_order', [])) != FEATURE_NAMES:
        raise ValueError('Unsupported calibration schema/feature order')
    eligible, v1, v2, calibrated = set(), set(), set(), set()
    hashes = {}
    for profile, windows, stem in [('host-outbound', outbound, 'host_outbound_iforest'),
                                   ('network', network, 'network_iforest')]:
        cutoff = float(config['thresholds'][profile]['threshold'])
        if not math.isfinite(cutoff) or cutoff < 0:
            raise ValueError('Invalid calibrated threshold')
        profile_keys = []
        for version, flags in [('v1', v1), ('v2', v2)]:
            path = args.model_dir / (stem + ('_v2' if version == 'v2' else '') + '.joblib')
            digest = sha256_file(path)
            hashes[profile+'_'+version] = digest
            if version == 'v2' and digest != config['training_models_sha256'][profile]:
                raise ValueError(f'Calibration/model hash mismatch: {profile}')
            bundle = load_model(path)
            if bundle.get('analysis_scope') != profile:
                raise ValueError(f'Wrong model scope: {path}')
            scores = score_windows(windows, bundle)['scores']
            keys = {window_key(r) for r in scores}
            if len(keys) != len(scores):
                raise ValueError('Duplicate scored windows')
            raw = {window_key(r) for r in scores if r['anomaly_score'] > 0}
            # Cross-check score-based predictions against the actual detector.
            if scores:
                detected = detect_ml_anomalies(windows, bundle)
                actual = {window_key(a) for a in detected['alerts']}
                if raw != actual or detected['analyzed_windows'] != len(keys):
                    raise ValueError(f'Score/detector disagreement: {profile} {version}')
            flags.update(raw)
            profile_keys.append(keys)
            if version == 'v2':
                calibrated.update(window_key(r) for r in scores if r['anomaly_score'] > cutoff)
        eligible.update(profile_keys[0] & profile_keys[1])
    behavioral = {window_key(a) for a in (detect_behavioral_anomalies(network) + detect_behavioral_anomalies(hosts))
                  if a.get('traffic_direction') in {'both', 'outbound'}}
    subsets = {'network': {k:c for k,c in groups.items() if k[0]=='network'},
               'host-outbound-all': {k:c for k,c in groups.items() if k[0]=='host'}}
    if args.host:
        subsets['host-outbound-target'] = {k:c for k,c in groups.items() if k[0]=='host' and k[1]==args.host}
        if not subsets['host-outbound-target']:
            raise ValueError(f'No outbound windows for target host {args.host}; verify the dataset report')
    if not subsets['network']:
        raise ValueError('No matching traffic for supplied subnet')
    reports = {name: compare_scope(g, eligible, behavioral, v1, v2, calibrated) for name,g in subsets.items()}
    result = {'input': str(args.input), 'labels': str(args.labels), 'subnets': args.subnet,
              'target_host': args.host, 'converted_records': len(labels),
              'flow_label_counts': dict(Counter(r['label'] for r in labels)),
              'source_sha256': sha256_file(args.input), 'labels_sha256': sha256_file(args.labels),
              'calibration_sha256': sha256_file(args.config), 'model_sha256': hashes,
              'window_seconds': 60, 'reports': reports,
              'limitations': ['Window positive if any included flow is malicious; negative only if all benign.',
                              'Metrics use common eligible labeled windows; excluded windows are reported.',
                              'Outbound only for host ML; inbound-only attacks are outside this comparison.',
                              'IoT-23 labels are flow annotations, not proof of detection of every individual attack.',
                              'IoT traffic differs from Windows training traffic; no threshold tuning on these results.']}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    for name, report in reports.items():
        print(f'\n[{name}] {report["coverage"]}')
        for method, m in report['metrics'].items():
            def fmt(v): return 'N/A' if v is None else f'{v:.4f}'
            print(f'{method:30} TP={m["TP"]} FP={m["FP"]} FN={m["FN"]} TN={m["TN"]} '
                  f'P={fmt(m["precision"])} R={fmt(m["recall"])} F1={fmt(m["f1"])} FPR={fmt(m["false_positive_rate"])}')
    print('Saved:', args.output)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('input','labels','model-dir','config','output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--subnet', action='append', required=True)
    p.add_argument('--host', help='Optional infected host for a separate outbound report')
    try:
        evaluate(p.parse_args())
    except (ValueError, OSError, KeyError) as exc:
        p.error(str(exc))


if __name__ == '__main__':
    main()
