"""Runtime inference tests with disposable models; no private capture required."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import joblib
import sklearn
from sklearn.ensemble import IsolationForest

from backend.app.analysis.analysis_service import analyze_network_log
from backend.app.analysis.detection import isolation_forest_v3 as v3
from backend.app.analysis.detection.experimental_rules import detect_br004
from backend.app.analysis.detection.isolation_forest import train_isolation_forest, save_model
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.app.analysis.parsers.connection_parser import parse_connection_log


class RuntimeV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.path = cls.root / 'test.log'
        cls.subnet = ['192.0.2.0/24']
        events = []
        for minute in range(40):
            for i in range(12 + minute % 5):
                events.append({'ts': 1700000040+minute*60+i, 'uid': f'{minute}-{i}',
                               'id.orig_h': '192.0.2.10', 'id.orig_p': 40000+i,
                               'id.resp_h': f'203.0.113.{1+i%4}', 'id.resp_p': 443,
                               'proto': 'tcp', 'duration': float(i+1), 'orig_bytes': 100+i,
                               'resp_bytes': 200+i, 'conn_state': 'S0' if minute%2 else 'SF'})
        cls.path.write_text('\n'.join(map(json.dumps, events))+'\n')
        parsed, errors = parse_connection_log(cls.path)
        assert not errors
        network, hosts = extract_network_and_host_features(parsed, cls.subnet)
        cls.rows = {'network': network, 'host-outbound': [w for w in hosts if w['traffic_direction']=='outbound']}
        cls.cfg = {'schema': v3.CALIBRATION_SCHEMA, 'thresholds': {}}
        for profile, (filename, variant) in v3.PROFILES.items():
            rows = cls.rows[profile]
            names = list(v3.FEATURE_SETS[variant])
            prep = {'features': names, 'medians': {n: 1.0 for n in names},
                    'missing_indicators': [], 'training_missing': {n: 0 for n in names}, 'vector_order': names}
            matrix = v3.transform(rows, prep)
            model = IsolationForest(n_estimators=10, random_state=42, contamination=.05).fit(matrix)
            bundle = {'schema': v3.SCHEMA, 'profile': profile, 'variant': variant, 'window_seconds':60,
                      'sklearn_version':sklearn.__version__, 'preprocessor':prep, 'model':model}
            path = cls.root / filename
            joblib.dump(bundle,path)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            cls.cfg['thresholds'][f'{profile}/{variant}'] = {'model_sha256':digest, 'threshold': -.05 if variant=='core' else .01}
            legacy,_ = train_isolation_forest(rows)
            legacy['analysis_scope'] = profile
            save_model(legacy, cls.root / ('network_iforest.joblib' if profile=='network' else 'host_outbound_iforest.joblib'))
        (cls.root/'iforest_v3_calibration.json').write_text(json.dumps(cls.cfg))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_scoring_matches_direct_decision_function(self):
        for profile in v3.PROFILES:
            bundle,t,digest,version = v3.load_calibrated_model(self.root,profile,self.cfg)
            rows = self.rows[profile]
            expected = [-float(x) for x in bundle['model'].decision_function(v3.transform(rows,bundle['preprocessor']))]
            result = v3.detect_v3_anomalies(rows,bundle,t,digest,version)
            self.assertEqual(result['analyzed_windows'],len(rows))
            self.assertEqual([a['raw_anomaly_score'] for a in result['alerts']], [x for x in expected if x>t])
            for a in result['alerts']:
                self.assertAlmostEqual(a['anomaly_score'],a['raw_anomaly_score']-t)
                self.assertGreater(a['anomaly_score'],0)

    def test_imputation_and_masks(self):
        p={'features':['a','b'],'medians':{'a':7.,'b':8.},'missing_indicators':['a','b']}
        self.assertEqual(v3.transform([{'a':None,'b':0}],p),[[7.,0.,1.,0.]])
        with self.assertRaises(KeyError): v3.transform([{'a':0}],p)
        with self.assertRaises(ValueError): v3.transform([{'a':float('nan'),'b':0}],p)

    def test_negative_threshold_and_strict_boundary(self):
        bundle,t,d,v = v3.load_calibrated_model(self.root,'host-outbound',self.cfg)
        with patch.object(bundle['model'],'decision_function',return_value=[.02,.05,.06]):
            result=v3.detect_v3_anomalies(self.rows['host-outbound'][:3],bundle,-.05,d,v)
        self.assertEqual(len(result['alerts']),1)
        self.assertEqual(result['alerts'][0]['raw_anomaly_score'],-.02)
        self.assertAlmostEqual(result['alerts'][0]['anomaly_score'],.03)

    def test_no_eligible_windows(self):
        bundle,t,d,v = v3.load_calibrated_model(self.root,'network',self.cfg)
        bad=dict(self.rows['network'][0],dst_port_observed_count=0)
        with patch.object(bundle['model'],'decision_function',side_effect=AssertionError):
            result=v3.detect_v3_anomalies([bad],bundle,t,d,v)
            self.assertEqual(result['analyzed_windows'],0)
            self.assertEqual(len(result['skipped_windows']),1)
            self.assertEqual(v3.detect_v3_anomalies([],bundle,t,d,v)['alerts'],[])

    def test_scope_and_digest(self):
        bundle,t,d,v = v3.load_calibrated_model(self.root,'network',self.cfg)
        with self.assertRaises(ValueError): v3.detect_v3_anomalies(self.rows['host-outbound'],bundle,t,d,v)
        cfg=json.loads(json.dumps(self.cfg))
        cfg['thresholds']['network/extended']['model_sha256']='bad'
        with patch.object(v3.joblib,'load',side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,'SHA256'): v3.load_calibrated_model(self.root,'network',cfg)

    def test_identity_changes_with_threshold(self):
        _,_,_,before=v3.load_calibrated_model(self.root,'network',self.cfg)
        cfg=json.loads(json.dumps(self.cfg)); cfg['thresholds']['network/extended']['threshold']+=.01
        _,_,_,after=v3.load_calibrated_model(self.root,'network',cfg)
        self.assertNotEqual(before,after)

    def test_default_preserves_v1_and_env_opt_in(self):
        with patch.dict('os.environ',{'LOG_ANALYZER_ML_MODE':'v1','LOG_ANALYZER_BR004':'0'}):
            first=analyze_network_log(self.path,self.subnet,self.root)
            explicit=analyze_network_log(self.path,self.subnet,self.root,ml_mode='v1',enable_br004=False)
        self.assertEqual(first,explicit)
        with patch.dict('os.environ',{'LOG_ANALYZER_ML_MODE':'v3','LOG_ANALYZER_BR004':'0'}):
            result=analyze_network_log(self.path,self.subnet,self.root)
        json.dumps(result,allow_nan=False)
        for p,(filename,variant) in v3.PROFILES.items():
            b,t,d,v=v3.load_calibrated_model(self.root,p,self.cfg)
            expected=v3.detect_v3_anomalies(self.rows[p],b,t,d,v)
            self.assertEqual(result['ml_statistics'][p]['alerts'],len(expected['alerts']))
        self.assertFalse(any('BR-004' in a['rule_ids'] for a in result['alerts']))

    def test_development_config_selects_extended_for_both_profiles(self):
        rows = self.rows['host-outbound']
        names = list(v3.FEATURE_SETS['extended'])
        prep = {'features': names, 'medians': {n: 1.0 for n in names},
                'missing_indicators': [], 'training_missing': {n: 0 for n in names}, 'vector_order': names}
        model = IsolationForest(n_estimators=10, random_state=42, contamination=.05).fit(v3.transform(rows, prep))
        bundle = {'schema': v3.SCHEMA, 'profile': 'host-outbound', 'variant': 'extended',
                  'window_seconds': 60, 'sklearn_version': sklearn.__version__, 'preprocessor': prep, 'model': model}
        path = self.root / v3.DEVELOPMENT_PROFILES['host-outbound'][0]
        joblib.dump(bundle, path)
        config = {'schema': v3.DEVELOPMENT_SCHEMA, 'thresholds': {
            'network/extended': {**self.cfg['thresholds']['network/extended'], 'threshold': .012},
            'host-outbound/extended': {'model_sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'threshold': .079}}}
        (self.root/'iforest_v3_development.json').write_text(json.dumps(config))
        from backend.app.analysis.detection.strategies import CalibratedDetection
        from backend.app.analysis.realtime.realtime_service import RealtimeService
        with patch.dict('os.environ', {'LOG_ANALYZER_V3_CONFIG': 'development'}):
            strategy = CalibratedDetection(self.root)
            realtime = RealtimeService(self.subnet, self.root, enable_br004=True)
            batch = analyze_network_log(self.path, self.subnet, self.root, ml_mode='v3', enable_br004=True)
            for profile in v3.DEVELOPMENT_PROFILES:
                loaded, threshold, digest, version = strategy.models[profile]
                self.assertEqual(loaded['variant'], 'extended')
                self.assertIn('-development-', version)
                self.assertEqual(threshold, config['thresholds'][profile+'/extended']['threshold'])
                self.assertEqual(realtime.models[profile][1:], strategy.models[profile][1:])
                expected = strategy.detect(profile, self.rows[profile])
                self.assertEqual(batch['ml_statistics'][profile]['alerts'], len(expected['alerts']))
        with patch.dict('os.environ', {'LOG_ANALYZER_V3_CONFIG': 'baseline'}):
            self.assertEqual(CalibratedDetection(self.root).models['host-outbound'][0]['variant'], 'core')

    def test_development_selection_missing_or_invalid_fails(self):
        with TemporaryDirectory() as tmp:
            with patch.dict('os.environ', {'LOG_ANALYZER_V3_CONFIG': 'development'}):
                with self.assertRaises(FileNotFoundError):
                    v3.load_calibration(tmp)
            with patch.dict('os.environ', {'LOG_ANALYZER_V3_CONFIG': 'invalid'}):
                with self.assertRaisesRegex(ValueError, 'LOG_ANALYZER_V3_CONFIG'):
                    v3.load_calibration(tmp)

    def test_missing_config_fails_without_fallback(self):
        with TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                analyze_network_log(self.path,self.subnet,tmp,ml_mode='v3',enable_br004=False)

    def test_optional_br004(self):
        for rows in self.rows.values():
            self.assertEqual(len(detect_br004(rows)),20)
        base=analyze_network_log(self.path,self.subnet,self.root,ml_mode='v3',enable_br004=False)
        enabled=analyze_network_log(self.path,self.subnet,self.root,ml_mode='v3',enable_br004=True)
        self.assertEqual(enabled['summary']['behavioral_alerts']-base['summary']['behavioral_alerts'],40)
        self.assertEqual(base['ml_statistics'],enabled['ml_statistics'])
        self.assertTrue(any('BR-004' in a['rule_ids'] for a in enabled['alerts']))

    def test_br004_minimum_coverage(self):
        w=dict(self.rows['network'][1],tcp_connection_count=20,tcp_state_observed_count=10,failed_connection_ratio=1.0)
        self.assertEqual(detect_br004([w]),[])
        w.update(tcp_connection_count=10,tcp_state_observed_count=10,failed_connection_ratio=.8,failed_tcp_count=8)
        self.assertEqual(len(detect_br004([w])),1)


if __name__=='__main__': unittest.main()
