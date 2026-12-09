"""Development-only threshold selection on the two converted IoT-23 captures.
Run inside the Log Analyzer backend container. No training or production changes.
"""
import argparse
from bisect import bisect_right
from pathlib import Path
import json
import math


def counts(tp, fp, pos, neg):
    fn, tn = pos - tp, neg - fp
    return dict(TP=tp, FP=fp, FN=fn, TN=tn,
                precision=tp/(tp+fp) if tp+fp else None,
                recall=tp/pos if pos else None,
                f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0.0,
                false_positive_rate=fp/neg if neg else None)


def prepare(scores, truth, rules):
    pos = sum(bool(y) for y in truth.values())
    neg = len(truth)-pos
    if not pos or not neg:
        raise ValueError('Both label classes required')
    base_tp = sum(bool(truth[k]) for k in rules if k in truth)
    base_fp = sum(not truth[k] for k in rules if k in truth)
    ps = sorted(scores[k] for k,y in truth.items() if y and k not in rules)
    ns = sorted(scores[k] for k,y in truth.items() if not y and k not in rules)
    return pos, neg, base_tp, base_fp, ps, ns


def evaluate_at(prepared, threshold):
    pos, neg, tp, fp, ps, ns = prepared
    return counts(tp+len(ps)-bisect_right(ps,threshold),
                  fp+len(ns)-bisect_right(ns,threshold), pos, neg)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--max-fpr', type=float, default=.05)
    parser.add_argument('--output', type=Path, default=Path('/tmp/v3_threshold_sweep.json'))
    args = parser.parse_args()
    if not 0 <= args.max_fpr <= 1:
        parser.error('--max-fpr must be between 0 and 1')
    import tests  # existing container import compatibility shim
    from backend.validation import calibrate_iforest_v3 as cal
    from backend.validation import experiment_iforest_v3 as exp
    model_dir = Path('/app/models')
    config = json.loads((model_dir/'iforest_v3_calibration.json').read_text())
    models = cal.get_models(model_dir)
    captures = {}
    for name, subnet in [('iot20','192.168.100.0/24'), ('iot34','192.168.1.0/24')]:
        root = Path('/tmp')/(name+'_v3')
        path = root/'conn.log'
        labels = exp.load_aligned_labels(path,root/'flow_labels.json')
        rows,n = cal.profile_rows(path,[subnet])
        if len(labels)!=n:
            raise ValueError('Label/parser count mismatch')
        groups = exp.aggregate_labels(labels,[subnet])
        exp.check_alignment(rows['network']+rows['host-outbound'],groups)
        truth = {k:exp.ground_truth(v) for k,v in groups.items()}
        digest = exp.sha256_file(path)
        if any(s['sha256']==digest for s in config['calibration_sessions']):
            raise ValueError('Capture used for calibration')
        captures[name] = (rows,truth,digest)
    report = {'note':'Development selection only. Both captures are used for threshold selection; independent validation is required.',
              'max_fpr_each_capture':args.max_fpr, 'profiles':{}}
    for (profile,variant),(bundle,digest) in models.items():
        current = cal.validate_record(config['thresholds'][f'{profile}/{variant}'],digest)
        inputs = {}
        for name,(rows,truth,source_digest) in captures.items():
            if any(s['sha256']==source_digest for s in bundle.get('training_sessions',[])):
                raise ValueError('Capture used for training')
            windows = rows[profile]
            scores = exp.scores_v3(windows,bundle)
            common = {k:truth[k] for k in scores if truth[k] is not None}
            old = {exp.window_key(a) for a in exp.detect_behavioral_anomalies(windows)}
            br = {exp.window_key(w) for w in windows if exp.candidate_decisions(w)['BR-004'] is True}
            inputs[name] = (scores,common,old,br)
        all_scores = sorted({s for scores,_,_,_ in inputs.values() for s in scores.values()})
        thresholds = sorted(set(all_scores+[math.nextafter(all_scores[0],-math.inf),0.0,current]))
        for mode in ('ml','hybrid','hybrid_BR004'):
            prepared = {name:prepare(scores,truth,set() if mode=='ml' else old if mode=='hybrid' else old|br)
                        for name,(scores,truth,old,br) in inputs.items()}
            def result(t):
                metrics = {name:evaluate_at(p,t) for name,p in prepared.items()}
                return {'threshold':t,'metrics':metrics,
                        'macro_f1':sum(m['f1'] for m in metrics.values())/len(metrics),
                        'worst_fpr':max(m['false_positive_rate'] for m in metrics.values())}
            feasible = [r for t in thresholds if (r:=result(t))['worst_fpr']<=args.max_fpr]
            best = max(feasible,key=lambda r:(r['macro_f1'],-r['worst_fpr'],r['threshold'])) if feasible else None
            report['profiles'].setdefault(profile,{})[variant+'_'+mode] = {
                'model_sha256':digest,'raw':result(0.0),'calibrated':result(current),'best_development':best}
            print(f'{profile}/{variant}/{mode}: '+('no feasible threshold' if best is None else
                  f't={best["threshold"]:.8f} macro-F1={best["macro_f1"]:.4f} max-FPR={best["worst_fpr"]:.4f}'))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8')
    print(f'Saved: {args.output}')


if __name__=='__main__':
    main()
