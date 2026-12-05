import unittest
from backend.validation.diagnose_iot23 import score_auc, detailed_counts

class DiagnosticTests(unittest.TestCase):
    def test_perfect_ranking(self):
        self.assertEqual(score_auc([0,1],[2,3]), 1.0)
    def test_reversed_ranking(self):
        self.assertEqual(score_auc([2,3],[0,1]), 0.0)
    def test_ties(self):
        self.assertEqual(score_auc([1,1],[1,1]), 0.5)
    def test_mixed_ranking(self):
        self.assertEqual(score_auc([0,1],[1,2]), 0.875)
    def test_missing_class(self):
        self.assertIsNone(score_auc([0],[]))
    def test_direction(self):
        rows=[{'src_ip':'192.0.2.1','dst_ip':'198.51.100.1','label':'malicious','detailed-label':'test'},
              {'src_ip':'198.51.100.1','dst_ip':'192.0.2.1','label':'malicious','detailed-label':'test'},
              {'src_ip':'192.0.2.1','dst_ip':'192.0.2.2','label':'malicious','detailed-label':'test'},
              {'src_ip':'192.0.2.1','dst_ip':'198.51.100.1','label':'benign','detailed-label':'test'}]
        d=detailed_counts(rows,['192.0.2.0/24'])
        self.assertEqual({r['direction']:r['count'] for r in d['malicious_flows_by_direction_and_label']},
                         {'outbound':1,'inbound':1,'internal':1})
        self.assertEqual(d['malicious_local_sources'],{'192.0.2.1':{'test':2}})

if __name__ == '__main__':
    unittest.main()
