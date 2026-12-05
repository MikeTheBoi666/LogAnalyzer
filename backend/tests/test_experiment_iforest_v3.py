"""Test di regressione del nuovo esperimento, senza dati o modelli locali."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from backend.validation import experiment_iforest_v3 as exp
from backend.app.analysis.detection.isolation_forest import train_isolation_forest, save_model


def row(i=0):
    r = {n: 1.0 for n in exp.CANDIDATE_FEATURE_NAMES}
    r.update(connection_count=1+i%3, unique_dst_ips=1, unique_dst_ports=1,
             max_unique_ports_single_dst_ip=1, dst_port_observed_count=1+i%3,
             mean_duration=None if i%2 else float(i),
             max_unique_dst_ips_single_port=None if i%2 else 1)
    return r


class ExperimentTests(unittest.TestCase):
    def test_feature_sets(self):
        self.assertEqual(len(exp.CORE), 6)
        self.assertEqual(len(exp.FEATURE_SETS['extended']), 15)

    def test_train_only_median_and_masks(self):
        p = exp.fit_preprocessor([row(0), row(1), row(2)], 'extended')
        self.assertEqual(p['medians']['mean_duration'], 1.0)
        test = row(5)
        v = exp.transform([test],p)[0]
        self.assertEqual(v[p['vector_order'].index('mean_duration')],1.0)
        self.assertEqual(v[p['vector_order'].index('mean_duration__missing')],1.0)
        self.assertEqual(p['medians']['mean_duration'],1.0)
        self.assertEqual(exp.transform([row(0)],p)[0][p['vector_order'].index('mean_duration')],0.0)

    def test_core_has_six_columns(self):
        p = exp.fit_preprocessor([row(0), row(1)],'core')
        self.assertEqual(len(exp.transform([row(1)],p)[0]),6)

    def test_missing_field_rejected(self):
        r = row(); del r['mean_duration']
        with self.assertRaises(KeyError): exp.fit_preprocessor([r],'extended')

    def test_all_missing_column_rejected(self):
        with self.assertRaises(ValueError): exp.fit_preprocessor([row(1)],'extended')

    def test_invalid_value_rejected(self):
        r = row(); r['mean_duration'] = float('nan')
        with self.assertRaises(ValueError): exp.value(r,'mean_duration')

    def test_not_enough_training(self):
        with self.assertRaises(ValueError): exp.train_bundle([row()], 'network','core')

    def test_offline_end_to_end_and_no_overwrite(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root = Path(tmp); model_dir=root/'models'
            sessions=[]
            # Due sessioni indipendenti di 20 minuti; test separato.
            for i,role in enumerate(['train','train','calibration','test']):
                path=root/f'{role}{i}.log'; lines=[]; labels=[]
                for minute in range(20):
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
            a=SimpleNamespace(manifest=manifest,model_dir=model_dir,output=root/'train.json')
            with patch.object(exp,'parse_connection_log',wraps=exp.parse_connection_log) as parse:
                report=exp.train(a)
                self.assertEqual(parse.call_count,2)
            self.assertEqual(len(report['models']),4)
            hashes={p:exp.sha256_file(p) for p in model_dir.glob('*.joblib')}
            with self.assertRaises(FileExistsError): exp.train(a)
            self.assertEqual(hashes,{p:exp.sha256_file(p) for p in hashes})
            training,_=exp.collect_training_features(exp.load_manifest(manifest,root),exp.parse_connection_log,exp.extract_network_and_host_features)
            for profile,rows in training.items():
                bundle,_=train_isolation_forest(rows); bundle['analysis_scope']=profile
                for suffix in ('','_v2'):
                    save_model(bundle,model_dir/f'{exp.STEMS[profile]}{suffix}.joblib')
            b=SimpleNamespace(input=path,labels=label_path,subnet=['192.0.2.0/24'],model_dir=model_dir,
                              v2_config=None,output=root/'eval.json')
            result=exp.evaluate(b)
            for p in result['profiles'].values():
                self.assertEqual(p['ml_eligible'],20)
                self.assertEqual(p['positive'],4)
                self.assertEqual(p['negative'],16)
                m=p['methods']['v3_extended']['metrics_common']
                self.assertEqual(sum(m[k] for k in ('TP','FP','FN','TN')),20)
            cfg = {'schema_version':1, 'feature_order':list(exp.CORE[:4]),
                   'thresholds':{p:{'threshold':0.1} for p in exp.STEMS},
                   'training_models_sha256':{p:exp.sha256_file(model_dir/f'{stem}_v2.joblib') for p,stem in exp.STEMS.items()}}
            b.v2_config=root/'calibration.json'; b.v2_config.write_text(json.dumps(cfg))
            calibrated = exp.evaluate(b)
            for p in calibrated['profiles'].values():
                self.assertLessEqual(p['methods']['v2_calibrated']['flagged_common'],p['methods']['v2']['flagged_common'])
            cfg['training_models_sha256']['network']='wrong'; b.v2_config.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError): exp.evaluate(b)
            b.v2_config=None
            b.labels=None; b.output=root/'unlabeled.json'
            result=exp.evaluate(b)
            self.assertNotIn('metrics_common',result['profiles']['network']['methods']['v3_core'])


if __name__ == '__main__': unittest.main()
