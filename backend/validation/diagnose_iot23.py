"""Read-only diagnostic of frozen Isolation Forest models on labeled IoT-23.
Run from the repository root. No training or threshold selection is performed.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import ipaddress
import json
from pathlib import Path


def describe(values):
    """Return a small, robust distribution summary, or None for an empty class."""
    from backend.validation.calibrate_iforest_v2 import percentile_linear
    if not values:
        return None
    return {'n': len(values), **{f'p{p}': percentile_linear(values, p)
                                  for p in (0, 25, 50, 75, 95, 100)}}


def score_auc(negative, positive):
    """AUC = probability that a positive has a higher score (+ half for ties)."""
    if not negative or not positive:
        return None
    from bisect import bisect_left, bisect_right
    negatives = sorted(negative)
    wins = sum((bisect_left(negatives, x) + bisect_right(negatives, x)) / 2
               for x in positive)
    return wins / (len(negatives) * len(positive))


def summarize_class_distributions(rows, fields):
    return {field: {label: describe([row[field] for row in rows if row['label'] == label])
                    for label in ('benign', 'malicious')} for field in fields}


def detailed_counts(labels, subnets):
    """Count actual malicious flows by source/destination pair and subtype.
    Do not infer infection or ground truth from addresses or labels alone.
    """
    nets = [ipaddress.ip_network(s, strict=False) for s in subnets]
    def local(value):
        ip = ipaddress.ip_address(value)
        return any(ip.version == net.version and ip in net for net in nets)
    categories = Counter()
    sources = defaultdict(Counter)
    for row in labels:
        if row['label'] != 'malicious':
            continue
        src, dst = row['src_ip'], row['dst_ip']
        sl, dl = local(src), local(dst)
        direction = 'internal' if sl and dl else 'outbound' if sl else 'inbound' if dl else 'outside'
        detail = row.get('detailed-label', 'unknown')
        categories[(direction, detail)] += 1
        if sl:
            sources[src][detail] += 1
    return {'malicious_flows_by_direction_and_label': [
                {'direction': d, 'detailed_label': label, 'count': count}
                for (d, label), count in categories.most_common()],
            'malicious_local_sources': {src: dict(c) for src, c in sources.items()}}


def diagnose(args):
    from backend.validation.evaluate_iot23 import (load_aligned_labels, aggregate_labels,
        check_alignment, ground_truth, window_key)
    from backend.validation.calibrate_iforest_v2 import FEATURE_NAMES, score_windows, sha256_file
    from backend.app.analysis.parsers.connection_parser import parse_connection_log
    from backend.app.analysis.features.network_features import extract_network_and_host_features
    from backend.app.analysis.detection.isolation_forest import load_model

    labels = load_aligned_labels(args.input, args.labels)
    groups = aggregate_labels(labels, args.subnet)
    events, errors = parse_connection_log(args.input)
    if errors or len(events) != len(labels):
        raise ValueError('Parser/labels mismatch')
    network, hosts = extract_network_and_host_features(events, local_subnets=args.subnet, window_seconds=60)
    outbound = [w for w in hosts if w['traffic_direction'] == 'outbound']
    check_alignment(list(network) + outbound, groups)
    truth = {key: ground_truth(counts) for key, counts in groups.items()}
    result = {'input': str(args.input), 'labels': str(args.labels), 'subnets': args.subnet,
              'input_sha256': sha256_file(args.input), 'labels_sha256': sha256_file(args.labels),
              'flow_label_counts': dict(Counter(r['label'] for r in labels)),
              'flow_details': detailed_counts(labels, args.subnet), 'profiles': {}}
    host_counts = defaultdict(Counter)
    for key, value in truth.items():
        if key[0] == 'host':
            host_counts[key[1]][{True: 'malicious', False: 'benign', None: 'unknown'}[value]] += 1
    result['outbound_window_counts_by_host'] = {h: dict(c) for h, c in host_counts.items()}
    for profile, windows, stem in [('network', network, 'network_iforest'),
                                    ('host-outbound', outbound, 'host_outbound_iforest')]:
        scored = {}
        hashes = {}
        for version in ('v1', 'v2'):
            path = args.model_dir / (stem + ('_v2' if version == 'v2' else '') + '.joblib')
            bundle = load_model(path)
            if bundle.get('analysis_scope') != profile:
                raise ValueError(f'Wrong model scope: {path}')
            hashes[version] = sha256_file(path)
            scores = score_windows(windows, bundle)['scores']
            scored[version] = {window_key(row): row['anomaly_score'] for row in scores}
            if len(scores) != len(scored[version]):
                raise ValueError('Duplicate scored windows')
        common = set(scored['v1']) & set(scored['v2'])
        rows = []
        for w in windows:
            key = window_key(w)
            if key not in common or truth[key] is None:
                continue
            if profile == 'host-outbound' and args.host and key[1] != args.host:
                continue
            rows.append({'label': 'malicious' if truth[key] else 'benign',
                         **{name: w[name] for name in FEATURE_NAMES},
                         **{f'{v}_score': scored[v][key] for v in ('v1', 'v2')}})
        if not rows:
            raise ValueError(f'No eligible labeled windows for {profile}; check subnet/host')
        fields = (*FEATURE_NAMES, 'v1_score', 'v2_score')
        stats = summarize_class_distributions(rows, fields)
        auc = {v: score_auc([r[f'{v}_score'] for r in rows if r['label']=='benign'],
                            [r[f'{v}_score'] for r in rows if r['label']=='malicious'])
               for v in ('v1', 'v2')}
        result['profiles'][profile] = {'selected_host': args.host if profile=='host-outbound' else None,
            'labeled_common_counts': dict(Counter(r['label'] for r in rows)),
            'model_sha256': hashes, 'roc_auc': auc, 'distributions': stats}
        print(f'\n[{profile}] {result["profiles"][profile]["labeled_common_counts"]}')
        for v, value in auc.items():
            print(f'ROC-AUC {v}: {value:.4f}' if value is not None else f'ROC-AUC {v}: N/A')
        for name, pair in stats.items():
            def fmt(d):
                return 'N/A' if d is None else f'{d["p50"]:.5g} (p25={d["p25"]:.5g}, p75={d["p75"]:.5g})'
            print(f'{name:38} benign: {fmt(pair["benign"])} | malicious: {fmt(pair["malicious"])}')
    print('\nMalicious flow details:', result['flow_details'])
    print('Outbound labeled windows by host:', result['outbound_window_counts_by_host'])
    result['limitations'] = ['Diagnostic only: do not select thresholds on these evaluation captures.',
        'AUC is based on signed anomaly scores; ties count as half.',
        'Host analysis is outbound only; labels apply to included flows.',
        'Only common ML-eligible and labeled windows are included in score distributions.',
        'Capture 20 contains very few positive windows; rankings are uncertain.']
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print('Saved:', args.output)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('input', 'labels', 'model-dir', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--subnet', action='append', required=True)
    p.add_argument('--host', help='Optional restriction for host-outbound distributions')
    try:
        diagnose(p.parse_args())
    except (ValueError, KeyError, OSError) as exc:
        p.error(str(exc))


if __name__ == '__main__':
    main()
