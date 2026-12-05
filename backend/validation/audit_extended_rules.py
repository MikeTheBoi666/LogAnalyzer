"""Diagnostica v3: distribuzioni per classe e regole candidate offline.
Non modifica il detector operativo, i modelli, le etichette o le soglie v1/v2.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from math import isfinite
from pathlib import Path

from backend.app.analysis.features.extended_features import CANDIDATE_FEATURE_NAMES
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.app.analysis.parsers.connection_parser import parse_connection_log
from backend.app.analysis.detection.behavioral import detect_behavioral_anomalies
from backend.validation.evaluate_iot23 import (
    aggregate_labels, check_alignment, ground_truth, load_aligned_labels,
    metrics, window_key,
)
from backend.validation.diagnose_iot23 import describe, score_auc

# Ipotesi conservative fissate prima del confronto per classe, NON soglie validate.
HORIZONTAL_MIN_TARGETS = 15
FAILED_MIN_OBSERVED = 10
FAILED_MIN_COVERAGE = 0.80
FAILED_MIN_RATIO = 0.80


def candidate_decisions(w):
    """True = segnale candidato, False = nessun segnale, None = non valutabile.

    BR-003 usa il massimo gruppo sorgente/protocollo/porta, non il totale IP.
    BR-004 richiede un campione TCP minimo e copertura degli stati osservati.
    In network scope BR-004 descrive il traffico aggregato, non un singolo host.
    """
    horizontal = w['max_unique_dst_ips_single_port']
    h = None if horizontal is None else horizontal >= HORIZONTAL_MIN_TARGETS
    tcp = w['tcp_connection_count']
    observed = w['tcp_state_observed_count']
    ratio = w['failed_connection_ratio']
    f = None
    if (tcp > 0 and observed >= FAILED_MIN_OBSERVED and
            observed / tcp >= FAILED_MIN_COVERAGE and ratio is not None):
        f = ratio >= FAILED_MIN_RATIO
    return {'BR-003': h, 'BR-004': f}


def observed_value(w, name):
    value = w[name]  # campo mancante => versione non compatibile, fallire esplicitamente
    return value if type(value) in (int, float) and isfinite(value) else None


def feature_report(windows, truth):
    groups = {'all': windows} if truth is None else {
        'benign': [w for w in windows if truth[window_key(w)] is False],
        'malicious': [w for w in windows if truth[window_key(w)] is True],
    }
    result = {}
    for name in CANDIDATE_FEATURE_NAMES:
        row, values = {}, {}
        for label, subset in groups.items():
            v = [observed_value(w, name) for w in subset]
            values[label] = [x for x in v if x is not None]
            n = len(values[label])
            row[label] = {'windows': len(subset), 'observed': n,
                          'missing': len(subset)-n,
                          'coverage': n/len(subset) if subset else None,
                          'distribution': describe(values[label])}
        if truth is not None:
            # AUC non orientata: indica la probabilità di valore maggiore nei positivi,
            # solo fra finestre con misura presente. Non è AUC di un modello ML.
            row['higher_value_auc_observed_only'] = score_auc(values['benign'], values['malicious'])
        result[name] = row
    return result


def audit_profile(windows, truth=None):
    keys = {window_key(w) for w in windows}
    if len(keys) != len(windows):
        raise ValueError('Duplicate window key')
    labeled = None if truth is None else {k: truth[k] for k in keys if truth[k] is not None}
    baseline = {window_key(a) for a in detect_behavioral_anomalies(windows)}
    decisions = {'BR-003': {}, 'BR-004': {}}
    for w in windows:
        for name, result in candidate_decisions(w).items():
            decisions[name][window_key(w)] = result
    rules = {}
    candidate_union = set()
    for name, values in decisions.items():
        flagged = {k for k, v in values.items() if v is True}
        evaluable = {k for k, v in values.items() if v is not None}
        candidate_union |= flagged
        row = {'evaluable': len(evaluable), 'not_evaluable': len(keys-evaluable),
               'flagged': len(flagged), 'new_vs_baseline': len(flagged-baseline)}
        if labeled is not None:
            row['metrics_all_labeled'] = metrics(labeled, flagged)
            row['metrics_evaluable_only'] = metrics({k: v for k,v in labeled.items() if k in evaluable}, flagged)
            row['not_evaluable_positive'] = sum(v for k,v in labeled.items() if k not in evaluable)
            row['not_evaluable_negative'] = sum(not v for k,v in labeled.items() if k not in evaluable)
        rules[name] = row
    for name, flagged in [('baseline_BR001_BR002', baseline),
                          ('baseline_plus_candidates', baseline|candidate_union)]:
        rules[name] = {'flagged': len(flagged), 'new_vs_baseline': len(flagged-baseline)}
        if labeled is not None:
            rules[name]['metrics_all_labeled'] = metrics(labeled, flagged)
    return {'windows': len(windows),
            'label_counts': None if truth is None else dict(Counter(
                {True:'malicious',False:'benign',None:'unknown'}[truth[k]] for k in keys)),
            'features': feature_report(windows, truth), 'rules': rules}


def run(args):
    events, errors = parse_connection_log(args.input)
    network, hosts = extract_network_and_host_features(events, args.subnet)
    outbound = [w for w in hosts if w['traffic_direction']=='outbound']
    truth = None
    if args.labels:
        labels = load_aligned_labels(args.input, args.labels)
        if errors or len(events)!=len(labels):
            raise ValueError('Parser/labels mismatch')
        groups = aggregate_labels(labels, args.subnet)
        check_alignment(list(network)+outbound, groups)
        truth = {key: ground_truth(counts) for key, counts in groups.items()}
    report = {'input':str(args.input),'labels':str(args.labels) if args.labels else None,
              'subnets':args.subnet,'valid_events':len(events),'invalid_rows':len(errors),
              'window_seconds':60,'experimental':True,
              'thresholds':{'horizontal_min_targets':HORIZONTAL_MIN_TARGETS,
                            'failed_min_observed':FAILED_MIN_OBSERVED,
                            'failed_min_coverage':FAILED_MIN_COVERAGE,
                            'failed_min_ratio':FAILED_MIN_RATIO},
              'limitations':['Diagnostic development only; no threshold tuning or production changes.',
                  'Unlabeled traffic: flags are not confirmed false positives.',
                  'None means not evaluable; all-labeled metrics count it as no signal.',
                  'Feature AUC is conditional on observed values, not a model score.',
                  'Positive windows contain at least one malicious flow; subtype not inferred.',
                  'Host results are outbound only.'],
              'profiles': {name:audit_profile(w,truth) for name,w in [('network',network),('host-outbound',outbound)]}}
    for name, profile in report['profiles'].items():
        print(f'\n[{name}] windows={profile["windows"]} labels={profile["label_counts"]}')
        for field,row in profile['features'].items():
            parts=[]
            for label in ('all','benign','malicious'):
                if label in row:
                    r=row[label]; d=r['distribution']; med='N/A' if d is None else f'{d["p50"]:.5g}'
                    parts.append(f'{label}: {r["observed"]}/{r["windows"]} median={med}')
            print(f'{field:38} '+ ' | '.join(parts))
        for rule,row in profile['rules'].items():
            print(f'{rule}: {row}')
    args.output.parent.mkdir(parents=True,exist_ok=True)
    if args.output.resolve() in {args.input.resolve(), args.labels.resolve() if args.labels else None}:
        raise ValueError('Output must differ from inputs')
    args.output.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n',encoding='utf-8')
    print('Saved:',args.output)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True)
    p.add_argument('--labels',type=Path)
    p.add_argument('--subnet',action='append',required=True)
    p.add_argument('--output',type=Path,required=True)
    try:
        run(p.parse_args())
    except (ValueError, KeyError, OSError) as exc:
        p.error(str(exc))


if __name__=='__main__':
    main()
