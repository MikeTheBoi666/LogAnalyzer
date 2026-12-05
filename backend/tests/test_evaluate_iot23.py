import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from backend.validation.evaluate_iot23 import (aggregate_labels, ground_truth,
    start_utc, check_alignment, compare_scope, metrics, load_aligned_labels)


def flow(src='192.0.2.10', dst='198.51.100.1', label='benign', ts=61):
    return dict(src_ip=src, dst_ip=dst, label=label, ts=ts)


class IoT23EvaluationTests(unittest.TestCase):
    def test_minute_boundary(self):
        self.assertNotEqual(start_utc(59.99), start_utc(60))
        self.assertEqual(start_utc(60), start_utc(119.99))

    def test_internal_flow_counted_once_network(self):
        groups = aggregate_labels([flow(dst='192.0.2.11')], ['192.0.2.0/24'])
        self.assertEqual(len(groups), 2)
        self.assertTrue(all(sum(c.values()) == 1 for c in groups.values()))

    def test_inbound_network_only_and_external_excluded(self):
        groups = aggregate_labels([flow(src='198.51.100.2', dst='192.0.2.10'),
                                   flow(src='198.51.100.3')], ['192.0.2.0/24'])
        self.assertEqual(len(groups), 1)
        self.assertEqual(next(iter(groups))[0], 'network')

    def test_label_precedence(self):
        from collections import Counter
        self.assertTrue(ground_truth(Counter(malicious=1, unknown=3)))
        self.assertIsNone(ground_truth(Counter(benign=1, unknown=1)))
        self.assertFalse(ground_truth(Counter(benign=3)))

    def test_feature_label_mismatch(self):
        groups = aggregate_labels([flow()], ['192.0.2.0/24'])
        with self.assertRaises(ValueError):
            check_alignment([], groups)

    def test_alignment_count(self):
        groups = aggregate_labels([flow()], ['192.0.2.0/24'])
        windows = [dict(analysis_scope=k[0], host_ip=k[1], traffic_direction=k[2],
                        window_start=k[3], connection_count=1) for k in groups]
        check_alignment(windows, groups)
        windows[0]['connection_count'] = 2
        with self.assertRaises(ValueError): check_alignment(windows, groups)

    def test_common_coverage(self):
        from collections import Counter
        g = {'a':Counter(malicious=1), 'b':Counter(benign=1), 'c':Counter(malicious=1), 'd':Counter(unknown=1)}
        r = compare_scope(g, {'a','b','d'}, {'c'}, {'a','b'}, {'a'}, {'a'})
        self.assertEqual(r['coverage']['excluded_ml_positive'], 1)
        self.assertEqual(r['coverage']['unknown_windows'], 1)
        self.assertEqual(r['metrics']['isolation_forest_v2']['TP'], 1)
        self.assertEqual(r['metrics']['isolation_forest_v2']['TN'], 1)
        self.assertEqual(r['behavioral_all_labeled']['TP'], 1)

    def test_undefined_metrics(self):
        self.assertIsNone(metrics({'a':True}, set())['false_positive_rate'])
        self.assertEqual(metrics({'a':True}, set())['f1'], 0)

    def test_sidecar_integrity(self):
        with TemporaryDirectory() as tmp:
            p, q = Path(tmp)/'conn.log', Path(tmp)/'labels.json'
            p.write_text(json.dumps({'uid':'C1','ts':61,'id.orig_h':'192.0.2.10','id.resp_h':'198.51.100.1'})+'\n')
            label = dict(flow(), uid='C1', output_line=1)
            q.write_text(json.dumps([label]))
            self.assertEqual(len(load_aligned_labels(p,q)), 1)
            label['uid']='C2'; q.write_text(json.dumps([label]))
            with self.assertRaises(ValueError): load_aligned_labels(p,q)


if __name__ == '__main__': unittest.main()
