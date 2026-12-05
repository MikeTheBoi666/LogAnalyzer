"""Tests for fixed, independent calibration of the v3 models."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from backend.validation import calibrate_iforest_v3 as cal
from backend.validation import experiment_iforest_v3 as exp


class CalibrationV3Tests(unittest.TestCase):
    def test_nearest_rank(self):
        scores=list(range(32))
        threshold=cal.threshold_for(scores)
        self.assertEqual(threshold,30)
        self.assertEqual(sum(v>threshold for v in scores),1)

    def test_negative_threshold_allowed(self):
        self.assertLess(cal.threshold_for([-.2]*30),0)

    def test_ties_do_not_exceed_target(self):
        self.assertEqual(cal.threshold_for([0.1]*40),.1)

    def test_invalid_inputs(self):
        for vals,rate in [([1]*29,.05),([1]*30,0),([float('nan')]*30,.05)]:
            with self.assertRaises(ValueError): cal.threshold_for(vals,rate)

    def test_hash_and_finite_threshold(self):
        self.assertEqual(cal.validate_record({'model_sha256':'abc','threshold':-.1},'abc'),-.1)
        with self.assertRaises(ValueError): cal.validate_record({'model_sha256':'wrong','threshold':0},'abc')
        with self.assertRaises(ValueError): cal.validate_record({'model_sha256':'abc','threshold':float('inf')},'abc')

    def test_end_to_end(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root=Path(tmp); model_dir=root/'models'; sessions=[]
            for i,role in enumerate(['train','train','calibration','test']):
                path=root/f'{role}{i}.log'; lines=[]; labels=[]
                for minute in range(32):
                    for j in range(2+minute%3):
                        ts=1700000040+minute*60+j+i*3600
                        uid=f'c{i}_{minute}_{j}'
                        ev={'ts':ts,'uid':uid,'id.orig_h':'192.0.2.10','id.orig_p':40000+j,
                            'id.resp_h':'203.0.113.1','id.resp_p':443,'proto':'tcp',
                            'duration':float(j+1),'orig_bytes':100+j,'resp_bytes':300+j,'conn_state':'SF'}
                        lines.append(json.dumps(ev)); labels.append({'output_line':len(lines),'uid':uid,'ts':ts,
                             'src_ip':'192.0.2.10','dst_ip':'203.0.113.1','label':'malicious' if minute%5==0 else 'benign'})
                path.write_text('\n'.join(lines)+'\n')
                sessions.append({'id':f's{i}','role':role,'path':str(path),'subnets':['192.0.2.0/24']})
            label_path=root/'labels.json'; label_path.write_text(json.dumps(labels))
            manifest=root/'manifest.json'; manifest.write_text(json.dumps({'sessions':sessions}))
            training=root/'train.json'; config=root/'calibration.json'
            exp.train(SimpleNamespace(manifest=manifest,model_dir=model_dir,output=training))
            hashes={p:exp.sha256_file(p) for p in model_dir.glob('*.joblib')}
            a=SimpleNamespace(manifest=manifest,training_report=training,model_dir=model_dir,output=config,target_rate=.05)
            with patch.object(cal,'profile_rows',wraps=cal.profile_rows) as parse:
                cfg=cal.calibrate(a)
                self.assertEqual(parse.call_count,1)
                self.assertEqual(parse.call_args.args[0],Path(sessions[2]['path']))
            self.assertEqual(len(cfg['thresholds']),4)
            for t in cfg['thresholds'].values():
                self.assertEqual(t['windows'],32)
                self.assertLessEqual(t['calibrated_flags'],1)
            b=SimpleNamespace(config=config,input=path,labels=label_path,subnet=['192.0.2.0/24'],model_dir=model_dir,output=root/'eval.json')
            result=cal.evaluate(b)
            for p in result['profiles'].values():
                self.assertEqual(p['eligible_windows'],32)
                self.assertEqual(p['positive'],7)
                for v in exp.FEATURE_SETS:
                    raw=p['methods'][f'{v}_raw_ml']; cooked=p['methods'][f'{v}_calibrated_ml']
                    self.assertEqual(raw['roc_auc_common'],cooked['roc_auc_common'])
                    self.assertEqual(sum(cooked['metrics_common'][k] for k in ('TP','FP','FN','TN')),32)
            self.assertEqual(hashes,{p:exp.sha256_file(p) for p in hashes})
            b.input=Path(sessions[2]['path']); b.labels=None
            with self.assertRaises(ValueError): cal.evaluate(b)
            b.input=Path(sessions[0]['path'])
            with self.assertRaises(ValueError): cal.evaluate(b)
            with self.assertRaises(FileExistsError): cal.calibrate(a)


if __name__=='__main__': unittest.main()
