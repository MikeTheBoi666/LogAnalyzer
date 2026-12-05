"""Offline v3 threshold experiment. No model fitting or production changes.
Calibration reads only the calibration sessions declared in the v2 manifest.
Thresholds are empirical quantiles, not guarantees of future false-positive rates.
Use only trusted locally generated joblib files.
"""
from __future__ import annotations

import argparse
import json
from math import ceil, isfinite
from pathlib import Path

from backend.validation import experiment_iforest_v3 as exp

SCHEMA = 'iforest-v3-calibration-1'


def threshold_for(scores, rate=0.05):
    """Nearest-rank quantile; strict > threshold, including ties.
    May be negative: unlike the v2 conservative procedure this can increase recall.
    """
    vals = sorted(scores)
    if not 0 < rate < 1 or len(vals) < 30 or not all(isfinite(x) for x in vals):
        raise ValueError('Require at least 30 finite scores and 0 < rate < 1')
    return float(vals[ceil((1-rate)*len(vals))-1])


def profile_rows(path, subnets):
    events, errors = exp.parse_connection_log(path)
    if errors or not events:
        raise ValueError('Expected nonempty capture with no malformed rows for this experiment')
    network, hosts = exp.extract_network_and_host_features(events, subnets, window_seconds=60)
    return {'network': network, 'host-outbound': [w for w in hosts if w['traffic_direction']=='outbound']}, len(events)


def get_models(directory):
    result = {}
    for profile in exp.STEMS:
        for variant in exp.FEATURE_SETS:
            path = exp.model_path(directory, profile, variant)
            result[(profile,variant)] = (exp.load_v3(path,profile,variant), exp.sha256_file(path))
    return result


def validate_record(record, digest):
    if record['model_sha256'] != digest:
        raise ValueError('Calibration/model SHA256 mismatch')
    threshold = record['threshold']
    if type(threshold) not in (int,float) or not isfinite(threshold):
        raise ValueError('Invalid calibrated threshold')
    return float(threshold)


def calibrate(args):
    sessions = exp.load_manifest(args.manifest, Path.cwd())
    training = json.loads(args.training_report.read_text(encoding='utf-8'))
    if training['schema'] != exp.SCHEMA or training['manifest_sha256'] != exp.sha256_file(args.manifest):
        raise ValueError('Training report/manifest mismatch')
    # Check that calibration content does not duplicate any training capture.
    train_hashes = {s['sha256'] for s in training['sessions'] if s['used_for_training']}
    models = get_models(args.model_dir)
    for (p,v),(bundle,digest) in models.items():
        if training['models'][f'{p}/{v}']['sha256'] != digest:
            raise ValueError('Training report/model mismatch')
    collected = {k: [] for k in models}
    used = []
    seen_hashes = set()
    for s in sessions:
        if s['role'] != 'calibration':
            continue
        digest = exp.sha256_file(s['path'])
        if digest in train_hashes or digest in seen_hashes:
            raise ValueError('Duplicate calibration/training capture content')
        seen_hashes.add(digest)
        rows,n = profile_rows(s['path'], s['subnets'])
        used.append({'id':s['id'],'sha256':digest,'valid_events':n,'subnets':s['subnets']})
        for key,(bundle,_) in models.items():
            # Score sessions independently, avoiding collisions in window keys.
            collected[key].extend(exp.scores_v3(rows[key[0]],bundle).values())
    if not used:
        raise ValueError('No calibration sessions')
    config = {'schema':SCHEMA,'target_flagged_rate':args.target_rate,
              'manifest_sha256':training['manifest_sha256'],'calibration_sessions':used,
              'thresholds':{},'note':'Unlabeled development calibration; observed flag rate is not verified FPR.'}
    for (p,v),(_,digest) in models.items():
        scores=collected[(p,v)]
        t=threshold_for(scores,args.target_rate)
        entry={'model_sha256':digest,'threshold':t,'windows':len(scores),
               'raw_flags':sum(x>0 for x in scores),'calibrated_flags':sum(x>t for x in scores)}
        config['thresholds'][f'{p}/{v}']=entry
        print(f'{p}/{v}: threshold={t:.8f}, flags {entry["raw_flags"]}->{entry["calibrated_flags"]}/{len(scores)}')
    if args.output.exists():
        raise FileExistsError('Refusing to overwrite calibration config')
    exp.write_report(args.output,config)
    return config


def evaluate(args):
    cfg=json.loads(args.config.read_text(encoding='utf-8'))
    if cfg['schema']!=SCHEMA:
        raise ValueError('Invalid calibration schema')
    models=get_models(args.model_dir)
    digest=exp.sha256_file(args.input)
    if any(s['sha256']==digest for s in cfg['calibration_sessions']):
        raise ValueError('Calibration data cannot serve as evaluation data')
    rows,n=profile_rows(args.input,args.subnet)
    truth=None
    if args.labels:
        labels=exp.load_aligned_labels(args.input,args.labels)
        if len(labels)!=n:
            raise ValueError('Label/parser count mismatch')
        groups=exp.aggregate_labels(labels,args.subnet)
        exp.check_alignment(rows['network']+rows['host-outbound'],groups)
        truth={k:exp.ground_truth(v) for k,v in groups.items()}
    report={'schema':SCHEMA,'input':str(args.input),'source_sha256':digest,
            'config_sha256':exp.sha256_file(args.config),'labels_sha256':exp.sha256_file(args.labels) if args.labels else None,
            'profiles':{},'note':'Development comparison; thresholds fixed using calibration only. Unlabeled flags are not false positives.'}
    for p,windows in rows.items():
        expected={exp.window_key(w) for w in windows if exp.eligible_window(w)}
        if not expected:
            raise ValueError(f'No eligible windows for {p}')
        common=None if truth is None else {k:truth[k] for k in expected if truth[k] is not None}
        old={exp.window_key(a) for a in exp.detect_behavioral_anomalies(windows)}
        br004={exp.window_key(w) for w in windows if exp.candidate_decisions(w)['BR-004'] is True}
        results={'total_windows':len(windows),'eligible_windows':len(expected),'methods':{}}
        if common is not None:
            results.update(positive=sum(common.values()),negative=len(common)-sum(common.values()),
                           evaluated_labeled_windows=len(common))
        for v in exp.FEATURE_SETS:
            bundle,mhash=models[(p,v)]
            if any(s['sha256']==digest for s in bundle.get('training_sessions',[])):
                raise ValueError('Training capture cannot serve as evaluation data')
            t=validate_record(cfg['thresholds'][f'{p}/{v}'],mhash)
            scores=exp.scores_v3(windows,bundle)
            if set(scores)!=expected:
                raise ValueError('Unexpected scored windows')
            for mode,threshold in [('raw',0.0),('calibrated',t)]:
                flags={k for k,x in scores.items() if x>threshold}
                for name,signal in [('ml',flags),('hybrid',flags|old),('hybrid_BR004',flags|old|br004)]:
                    signal=signal & expected
                    data={'threshold':threshold,'flagged':len(signal),'flagged_ratio':len(signal)/len(expected)}
                    if common is not None:
                        data['metrics_common']=exp.metrics(common,signal)
                        if name=='ml':
                            data['roc_auc_common']=exp.score_auc([scores[k] for k,y in common.items() if not y],[scores[k] for k,y in common.items() if y])
                    key=f'{v}_{mode}_{name}'
                    results['methods'][key]=data
                    m=data.get('metrics_common',{})
                    print(f'{p}/{key}: flags={len(signal)}'+(f' TP={m["TP"]} FP={m["FP"]} F1={m["f1"]}' if m else ''))
        report['profiles'][p]=results
    exp.write_report(args.output,report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    c=sub.add_parser('calibrate')
    c.add_argument('--manifest',type=Path,required=True)
    c.add_argument('--training-report',type=Path,required=True)
    c.add_argument('--target-rate',type=float,default=.05)
    e=sub.add_parser('evaluate')
    e.add_argument('--config',type=Path,required=True)
    e.add_argument('--input',type=Path,required=True)
    e.add_argument('--subnet',action='append',required=True)
    e.add_argument('--labels',type=Path)
    for cmd in (c,e):
        cmd.add_argument('--model-dir',type=Path,default=Path('backend/models'))
        cmd.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    (calibrate if args.command=='calibrate' else evaluate)(args)

if __name__=='__main__':
    main()
