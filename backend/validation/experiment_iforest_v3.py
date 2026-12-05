"""Esperimento offline v3: training separato e confronto a parità di finestre.
Non usa i dataset etichettati per il fit e non modifica il detector operativo.
Eseguire dalla root del progetto. Caricare soltanto modelli joblib fidati.
"""
from __future__ import annotations

import argparse
import json
from math import isfinite
from pathlib import Path
from statistics import median

import joblib
import sklearn
from sklearn.ensemble import IsolationForest

from backend.app.analysis.features.extended_features import CANDIDATE_FEATURE_NAMES
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.app.analysis.parsers.connection_parser import parse_connection_log
from backend.app.analysis.detection.isolation_forest import load_model
from backend.app.analysis.detection.behavioral import detect_behavioral_anomalies
from backend.training.train_multisession import (
    load_manifest, collect_training_features, eligible_window, sha256_file,
)
from backend.validation.calibrate_iforest_v2 import score_windows
from backend.validation.evaluate_iot23 import (
    load_aligned_labels, aggregate_labels, check_alignment, ground_truth, window_key, metrics,
)
from backend.validation.diagnose_iot23 import score_auc
from backend.validation.audit_extended_rules import candidate_decisions

CORE = (*CANDIDATE_FEATURE_NAMES[:5], 'destination_concentration')
FEATURE_SETS = {'core': CORE, 'extended': CANDIDATE_FEATURE_NAMES}
STEMS = {'network': 'network_iforest', 'host-outbound': 'host_outbound_iforest'}
SCHEMA = 'experimental-iforest-v3-1'


def value(row, name):
    """None indica una misura assente; un campo assente indica schema errato."""
    v = row[name]
    if v is None:
        return None
    if type(v) not in (int, float) or not isfinite(v) or v < 0:
        raise ValueError(f'Invalid feature {name}: {v!r}')
    return float(v)


def fit_preprocessor(rows, variant):
    """Mediane sul solo training. Maschere solo dove il training ha missing.
    Nessun indicatore costante aggiunto al modello, nessun fit sui dati di test.
    """
    names = FEATURE_SETS[variant]
    medians, missing = {}, {}
    for name in names:
        values = [value(w, name) for w in rows]
        observed = [v for v in values if v is not None]
        if not observed:
            raise ValueError(f'No observed training value for {name}')
        medians[name] = float(median(observed))
        missing[name] = len(rows) - len(observed)
    indicators = [name for name in names if missing[name]] if variant == 'extended' else []
    return {'features': list(names), 'medians': medians, 'training_missing': missing,
            'missing_indicators': indicators,
            'vector_order': list(names) + [f'{name}__missing' for name in indicators]}


def transform(rows, prep):
    """Applica la trasformazione congelata. Zero rimane zero."""
    result = []
    for row in rows:
        values = {name: value(row, name) for name in prep['features']}
        result.append([prep['medians'][n] if values[n] is None else values[n]
                       for n in prep['features']] +
                      [float(values[n] is None) for n in prep['missing_indicators']])
    return result


def train_bundle(rows, profile, variant):
    if len(rows) < 30 or not all(eligible_window(w) for w in rows):
        raise ValueError('Require at least 30 v1/v2-eligible training windows')
    prep = fit_preprocessor(rows, variant)
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42, n_jobs=-1)
    model.fit(transform(rows, prep))
    return {'schema': SCHEMA, 'profile': profile, 'variant': variant,
            'window_seconds': 60, 'training_samples': len(rows),
            'sklearn_version': sklearn.__version__, 'preprocessor': prep, 'model': model}


def model_path(directory, profile, variant):
    return directory / f'{STEMS[profile]}_v3_{variant}.joblib'


def write_report(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, allow_nan=False)
    print(f'Saved: {path}')


def train(args):
    sessions = load_manifest(args.manifest, Path.cwd())
    rows, session_reports = collect_training_features(sessions, parse_connection_log,
                                                     extract_network_and_host_features)
    targets = {(p, v): model_path(args.model_dir, p, v) for p in STEMS for v in FEATURE_SETS}
    if any(path.exists() for path in targets.values()):
        raise FileExistsError('v3 model already exists; choose an empty new output directory or archive v3 first')
    report = {'schema': SCHEMA, 'manifest_sha256': sha256_file(args.manifest),
              'sklearn_version': sklearn.__version__, 'sessions': session_reports, 'models': {},
              'note': 'Same v2 eligible windows; only train sessions fitted; no threshold calibration.'}
    bundles = {key: train_bundle(rows[key[0]], *key) for key in targets}
    args.model_dir.mkdir(parents=True, exist_ok=True)
    created = []
    try:
        for (profile, variant), path in targets.items():
            bundle = bundles[(profile, variant)]
            bundle['training_sessions'] = [s for s in session_reports if s['used_for_training']]
            # Apertura esclusiva: non sovrascrivere nemmeno in caso di esecuzione concorrente.
            with path.open('xb') as f:
                created.append(path)
                joblib.dump(bundle, f)
            report['models'][f'{profile}/{variant}'] = {
                'file': path.name, 'sha256': sha256_file(path),
                'training_samples': bundle['training_samples'], **bundle['preprocessor']}
            print(f'{profile}/{variant}: {bundle["training_samples"]} training windows, '
                  f'{len(bundle["preprocessor"]["vector_order"])} input columns')
        write_report(args.output, report)
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return report


def load_v3(path, profile, variant):
    bundle = joblib.load(path)  # Solo artefatti locali generati da questo progetto.
    if (bundle.get('schema') != SCHEMA or bundle.get('profile') != profile or
            bundle.get('variant') != variant or bundle.get('window_seconds') != 60 or
            tuple(bundle['preprocessor']['features']) != FEATURE_SETS[variant]):
        raise ValueError(f'Unexpected v3 model schema/scope: {path}')
    if bundle['sklearn_version'] != sklearn.__version__:
        raise ValueError(f'Scikit-learn version mismatch: {path}')
    prep = bundle['preprocessor']
    expected = prep['features'] + [f'{n}__missing' for n in prep['missing_indicators']]
    if (prep['vector_order'] != expected or bundle['model'].n_features_in_ != len(expected)):
        raise ValueError(f'Invalid v3 feature order: {path}')
    return bundle


def scores_v3(rows, bundle):
    rows = [w for w in rows if eligible_window(w)]
    if not rows:
        return {}
    scores = [-float(v) for v in bundle['model'].decision_function(transform(rows, bundle['preprocessor']))]
    if len(scores) != len(rows) or not all(isfinite(x) for x in scores):
        raise ValueError('Invalid v3 scores')
    result = {window_key(w): v for w, v in zip(rows, scores)}
    if len(result) != len(rows):
        raise ValueError('Duplicate scored windows')
    return result


def evaluate_profile(profile, rows, truth, args):
    keys = {window_key(w) for w in rows}
    if len(keys) != len(rows):
        raise ValueError('Duplicate window key')
    expected = {window_key(w) for w in rows if eligible_window(w)}
    scores, hashes, missing = {}, {}, {}
    stem = STEMS[profile]
    for version, suffix in [('v1', ''), ('v2', '_v2')]:
        path = args.model_dir / f'{stem}{suffix}.joblib'
        bundle = load_model(path)
        if bundle.get('analysis_scope') != profile:
            raise ValueError(f'Wrong model scope: {path}')
        scored = score_windows(rows, bundle)['scores']
        scores[version] = {window_key(w): w['anomaly_score'] for w in scored}
        hashes[version] = sha256_file(path)
    for variant in FEATURE_SETS:
        path = model_path(args.model_dir, profile, variant)
        bundle = load_v3(path, profile, variant)
        version = 'v3_' + variant
        scores[version] = scores_v3(rows, bundle)
        hashes[version] = sha256_file(path)
        missing[version] = {n: sum(value(w,n) is None for w in rows if window_key(w) in expected)
                            for n in FEATURE_SETS[variant]}
    if any(set(s) != expected for s in scores.values()):
        raise ValueError('Models did not score the same eligible windows')
    # Confronto a soglia nativa comune nella semantica, non nello score numerico.
    flags = {n: {k for k,v in s.items() if v > 0} for n,s in scores.items()}
    old_rules = {window_key(a) for a in detect_behavioral_anomalies(rows)}
    br004 = {window_key(w) for w in rows if candidate_decisions(w)['BR-004'] is True}
    flags['baseline_rules'] = old_rules
    flags['BR004'] = br004
    flags['baseline_plus_BR004'] = old_rules | br004
    for n in scores:
        flags['hybrid_' + n] = flags[n] | old_rules
        flags['hybrid_' + n + '_BR004'] = flags[n] | old_rules | br004
    if args.v2_config:
        cfg = json.loads(args.v2_config.read_text(encoding='utf-8'))
        if (cfg.get('schema_version') != 1 or tuple(cfg['feature_order']) != CORE[:4] or
                cfg['training_models_sha256'][profile] != hashes['v2']):
            raise ValueError('v2 calibration is incompatible with model')
        threshold = float(cfg['thresholds'][profile]['threshold'])
        if not isfinite(threshold) or threshold < 0:
            raise ValueError('Invalid v2 calibration threshold')
        flags['v2_calibrated'] = {k for k,v in scores['v2'].items() if v > threshold}
        flags['hybrid_v2_calibrated'] = flags['v2_calibrated'] | old_rules
        flags['hybrid_v2_calibrated_BR004'] = flags['v2_calibrated'] | old_rules | br004
    result = {'total_windows': len(keys), 'ml_eligible': len(expected),
              'ml_excluded': len(keys-expected), 'model_sha256': hashes,
              'imputed_values_by_feature': missing, 'methods': {}}
    labeled = None if truth is None else {k:truth[k] for k in keys if truth[k] is not None}
    common = None if labeled is None else {k:v for k,v in labeled.items() if k in expected}
    if common is not None:
        result.update({'labeled_windows': len(labeled), 'unknown_windows': len(keys)-len(labeled),
                       'evaluated_labeled_windows': len(common), 'positive': sum(common.values()),
                       'negative': len(common)-sum(common.values()),
                       'excluded_positive': sum(v for k,v in labeled.items() if k not in expected),
                       'excluded_negative': sum(not v for k,v in labeled.items() if k not in expected)})
    for name, flagged in flags.items():
        f = flagged & expected
        row = {'flagged_common': len(f), 'flagged_ratio_common': len(f)/len(expected) if expected else None,
               'flagged_all_windows': len(flagged)}
        if common is not None:
            row['metrics_common'] = metrics(common, f)
            if name in scores:
                row['roc_auc_common'] = score_auc([scores[name][k] for k,v in common.items() if not v],
                                                 [scores[name][k] for k,v in common.items() if v])
        result['methods'][name] = row
    return result


def evaluate(args):
    events, errors = parse_connection_log(args.input)
    network, hosts = extract_network_and_host_features(events, args.subnet, window_seconds=60)
    outbound = [w for w in hosts if w['traffic_direction'] == 'outbound']
    if not network:
        raise ValueError('No matching network windows')
    truth = None
    if args.labels:
        labels = load_aligned_labels(args.input, args.labels)
        if errors or len(events) != len(labels):
            raise ValueError('Parser/labels mismatch')
        groups = aggregate_labels(labels, args.subnet)
        check_alignment(list(network)+outbound, groups)
        truth = {key: ground_truth(c) for key,c in groups.items()}
    report = {'schema': SCHEMA, 'input': str(args.input), 'source_sha256': sha256_file(args.input),
              'labels_sha256': sha256_file(args.labels) if args.labels else None,
              'subnets': args.subnet, 'valid_events': len(events), 'invalid_rows': len(errors),
              'notes': ['Development comparison only; no fitting or threshold changes.',
                        'Unknown labels excluded; same eligible labeled windows for all methods.',
                        'Unlabeled alerts are not confirmed false positives.',
                        'BR004 experimental only; scope/direction windows are separate.'],
              'profiles': {p:evaluate_profile(p,w,truth,args) for p,w in
                           [('network',network),('host-outbound',outbound)]}}
    for profile, data in report['profiles'].items():
        print(f'\n[{profile}] {data["ml_eligible"]}/{data["total_windows"]} eligible')
        for name, row in data['methods'].items():
            m = row.get('metrics_common')
            details = '' if m is None else f' TP={m["TP"]} FP={m["FP"]} FN={m["FN"]} TN={m["TN"]} F1={m["f1"]}'
            if 'roc_auc_common' in row:
                details += f' AUC={row["roc_auc_common"]}'
            print(f'{name:30} flags={row["flagged_common"]}{details}')
    write_report(args.output, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    t = sub.add_parser('train')
    t.add_argument('--manifest', type=Path, required=True)
    e = sub.add_parser('evaluate')
    e.add_argument('--input', type=Path, required=True)
    e.add_argument('--subnet', action='append', required=True)
    e.add_argument('--labels', type=Path)
    e.add_argument('--v2-config', type=Path)
    for cmd in (t,e):
        cmd.add_argument('--model-dir', type=Path, default=Path('backend/models'))
        cmd.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    (train if args.command=='train' else evaluate)(args)


if __name__ == '__main__':
    main()
