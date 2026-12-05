import unittest
from datetime import datetime, timezone, timedelta
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.validation.audit_extended_rules import candidate_decisions, audit_profile, feature_report
from backend.validation.evaluate_iot23 import window_key


def event(i=0, **changes):
    e={'timestamp':(datetime(2026,12,1,tzinfo=timezone.utc)+timedelta(seconds=i)).isoformat(),
       'source_type':'connection','src_ip':'192.168.1.10','dst_ip':f'192.0.2.{i+1}',
       'dst_port':443,'protocol':'tcp','conn_state':'S0','duration':1.0,
       'bytes_sent':0,'bytes_received':0}
    e.update(changes)
    return e


def windows(events):
    net,hosts=extract_network_and_host_features(events,['192.168.1.0/24'])
    return net, [w for w in hosts if w['traffic_direction']=='outbound']


class ExtendedRulesAuditTests(unittest.TestCase):
    def test_horizontal_threshold(self):
        for n, expected in [(14,False),(15,True)]:
            net,_=windows([event(i) for i in range(n)])
            self.assertIs(candidate_decisions(net[0])['BR-003'],expected)

    def test_no_mixing_sources(self):
        net,_=windows([event(i,src_ip='192.168.1.10' if i<8 else '192.168.1.11') for i in range(16)])
        self.assertIs(candidate_decisions(net[0])['BR-003'],False)

    def test_failed_ratio_threshold(self):
        for failed, expected in [(7,False),(8,True)]:
            net,_=windows([event(i,conn_state='S0' if i<failed else 'SF') for i in range(10)])
            self.assertIs(candidate_decisions(net[0])['BR-004'],expected)

    def test_small_sample(self):
        net,_=windows([event(i) for i in range(9)])
        self.assertIsNone(candidate_decisions(net[0])['BR-004'])

    def test_low_state_coverage(self):
        net,_=windows([event(i,conn_state='S0' if i<10 else None) for i in range(20)])
        self.assertIsNone(candidate_decisions(net[0])['BR-004'])

    def test_non_tcp(self):
        net,_=windows([event(protocol='icmp',dst_port=None)])
        self.assertEqual(candidate_decisions(net[0]),{'BR-003':None,'BR-004':None})

    def test_labeled_metrics_and_missing(self):
        _,host=windows([event(i) for i in range(15)]+[event(0,src_ip='192.168.1.11',protocol='udp')])
        truth={window_key(w):w['host_ip']=='192.168.1.10' for w in host}
        report=audit_profile(host,truth)
        self.assertEqual(report['rules']['BR-004']['metrics_all_labeled']['TP'],1)
        self.assertEqual(report['rules']['BR-004']['metrics_all_labeled']['TN'],1)
        self.assertEqual(report['rules']['BR-004']['not_evaluable_negative'],1)
        self.assertEqual(report['features']['failed_connection_ratio']['benign']['observed'],0)
        self.assertIsNone(report['features']['failed_connection_ratio']['higher_value_auc_observed_only'])
        self.assertEqual(report['rules']['baseline_plus_candidates']['new_vs_baseline'],1)

    def test_unlabeled_no_metrics(self):
        net,_=windows([event()])
        report=audit_profile(net)
        self.assertIsNone(report['label_counts'])
        self.assertNotIn('metrics_all_labeled',report['rules']['BR-003'])

    def test_unknown_excluded(self):
        net,_=windows([event()])
        report=audit_profile(net,{window_key(net[0]):None})
        self.assertEqual(report['label_counts'],{'unknown':1})
        self.assertEqual(report['features']['connection_count']['benign']['windows'],0)

if __name__=='__main__':
    unittest.main()
