"""Deterministic tests; real ten-minute benchmark is separate."""
from datetime import datetime, timezone
import json
import unittest
from unittest.mock import patch
from pathlib import Path

from backend.app.analysis.realtime.stream_reader import StreamReader
from backend.app.analysis.realtime.window_manager import WindowManager
from backend.app.analysis.realtime.realtime_service import RealtimeService
from backend.app.analysis.analysis_service import analyze_network_log
from backend.app.analysis.parsers.connection_parser import normalize_connection
from backend.validation.benchmark_n01 import replay_lines,run_replay,assess
# Reuse the repository's existing disposable model fixture, without importing
# its TestCase into this module's discovery namespace.
if __package__:
    from . import test_runtime_iforest_v3 as fixtures
else:
    import test_runtime_iforest_v3 as fixtures

EPOCH=1700000040  # divisible by 60
SUBNET=['192.0.2.0/24']


def record(ts=EPOCH, i=0):
    return {'ts':ts,'uid':str(i),'id.orig_h':'192.0.2.10','id.orig_p':40000,
            'id.resp_h':'203.0.113.1','id.resp_p':443,'proto':'tcp','duration':1.,
            'orig_bytes':100,'resp_bytes':200,'conn_state':'SF'}


def line(ts=EPOCH,i=0):
    return (json.dumps(record(ts,i))+'\n').encode()


class StreamTests(unittest.TestCase):
    def test_partial_and_multiple_lines(self):
        r=StreamReader(); data=line()
        self.assertEqual(list(r.feed(data[:10])),[])
        self.assertEqual(len(list(r.feed(data[10:]+line(i=1)))),2)
        self.assertEqual(list(r.finish()),[])

    def test_malformed_and_blank(self):
        r=StreamReader(); rows=list(r.feed(b'\n{bad}\n'+line()))
        self.assertEqual(len(rows),2); self.assertIsNotNone(rows[0][1]);self.assertIsNotNone(rows[1][0])

    def test_oversized_recovers(self):
        r=StreamReader(max_line_bytes=512)
        self.assertEqual(len(list(r.feed(b'x'*600))),1)
        self.assertEqual(len(list(r.feed(b'ignored\n'+line()))),1)

    def test_eof_without_newline(self):
        r=StreamReader(); self.assertEqual(list(r.feed(line()[:-1])),[])
        self.assertEqual(len(list(r.finish())),1)
        self.assertEqual(list(r.finish()),[])


class WindowTests(unittest.TestCase):
    def test_boundary_and_idle_tick(self):
        w=WindowManager();w.advance(EPOCH+59)
        self.assertEqual(w.add(normalize_connection(record(EPOCH+59))), 'accepted')
        self.assertEqual(w.advance(EPOCH+60),[])
        self.assertEqual(w.add(normalize_connection(record(EPOCH+60))), 'accepted')
        closed=w.advance(EPOCH+61)
        self.assertEqual([x[:2] for x in closed],[(EPOCH,EPOCH+60)])
        self.assertEqual(w.advance(EPOCH+61),[])
        self.assertEqual(w.buffered_events,1)
        self.assertEqual(len(w.advance(EPOCH+121)),1)

    def test_late_and_future(self):
        w=WindowManager();w.advance(EPOCH+60.5)
        self.assertEqual(w.add(normalize_connection(record(EPOCH+59))), 'accepted')
        w.advance(EPOCH+61)
        self.assertEqual(w.add(normalize_connection(record(EPOCH+59))), 'late')
        self.assertEqual(w.add(normalize_connection(record(EPOCH+90))), 'future')

    def test_out_of_order_within_window(self):
        w=WindowManager();w.advance(EPOCH+40)
        for offset in (35,5,20):
            self.assertEqual(w.add(normalize_connection(record(EPOCH+offset))), 'accepted')
        self.assertEqual(len(w.advance(EPOCH+61)[0][2]),3)

    def test_overflow_and_clock_regression(self):
        w=WindowManager(max_buffered_events=1);w.advance(EPOCH)
        w.add(normalize_connection(record()))
        with self.assertRaises(BufferError): w.add(normalize_connection(record()))
        with self.assertRaises(ValueError): w.advance(EPOCH-1)


class RuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RuntimeV3Tests.setUpClass()
        cls.root=fixtures.RuntimeV3Tests.root

    @classmethod
    def tearDownClass(cls):
        fixtures.RuntimeV3Tests.tearDownClass()

    def test_batch_equivalence_and_models_once(self):
        records=[record(EPOCH+minute*60+i/10,i) for minute in range(2) for i in range(130)]
        # Force inbound behavioral evidence as well.
        records.extend(dict(record(EPOCH+10+i/10,i), **{'id.orig_h':'203.0.113.2','id.resp_h':'192.0.2.10','id.resp_p':i+1}) for i in range(20))
        records.sort(key=lambda r:r['ts'])
        path=self.root/'realtime_equiv.log'; path.write_text(''.join(json.dumps(r)+'\n' for r in records))
        expected=analyze_network_log(path,SUBNET,self.root,ml_mode='v3',enable_br004=True)
        from backend.app.analysis.detection import strategies as module
        with patch.object(module,'load_calibrated_model',wraps=module.load_calibrated_model) as loader:
            service=RealtimeService(SUBNET,self.root,enable_br004=True)
            results=[]
            for r in records:
                results.extend(service.ingest((json.dumps(r)+'\n').encode(),r['ts']))
            results.extend(service.tick(EPOCH+121))
            self.assertEqual(loader.call_count,2)
        actual=[a for window in results for a in window['alerts']]
        self.assertTrue(expected['alerts'])
        self.assertEqual(len(actual),len(expected['alerts']))
        for a,b in zip(actual,expected['alerts']):
            self.assertEqual({k:v for k,v in a.items() if k not in ('evidence','max_anomaly_score')},
                             {k:v for k,v in b.items() if k not in ('evidence','max_anomaly_score')})
            if a['max_anomaly_score'] is not None:
                self.assertAlmostEqual(a['max_anomaly_score'],b['max_anomaly_score'],places=12)
            for x,y in zip(a['evidence'],b['evidence']):
                self.assertEqual(x.keys(),y.keys())
                for key in x:
                    if isinstance(x[key],float): self.assertAlmostEqual(x[key],y[key],places=12)
                    else: self.assertEqual(x[key],y[key])
        self.assertEqual(service.statistics()['processed_events'],len(records))
        self.assertEqual(service.statistics()['buffered_events'],0)

    def test_invalid_late_and_future_accounting(self):
        s=RealtimeService(SUBNET,self.root)
        s.ingest(line()+b'{bad}\n',EPOCH)
        self.assertEqual(len(s.tick(EPOCH+61)),1)
        s.ingest(line(EPOCH)+line(EPOCH+100),EPOCH+61)
        stats=s.statistics()
        self.assertEqual((stats['valid_events'],stats['invalid_rows'],stats['accepted'],stats['late'],stats['future']),(3,1,1,1,1))

    def test_normalized_callback_includes_late_records_and_eof(self):
        s = RealtimeService(SUBNET, self.root)
        received = []
        payload = line()
        s.ingest(payload[:10], EPOCH, on_event=received.append)
        self.assertEqual(received, [])
        s.ingest(payload[10:], EPOCH, on_event=received.append)
        s.tick(EPOCH + 61)
        s.ingest(payload.rstrip(b'\n'), EPOCH + 61, on_event=received.append)
        s.finish_input(EPOCH + 61, on_event=received.append)
        self.assertEqual(len(received), 2)
        self.assertEqual(s.statistics()['late'], 1)

    def test_overflow_fails_session(self):
        s=RealtimeService(SUBNET,self.root,max_buffered_events=1)
        with self.assertRaises(BufferError): s.ingest(line()+line(),EPOCH)
        self.assertTrue(s.statistics()['failed'])
        with self.assertRaises(RuntimeError): s.tick(EPOCH+61)

    def test_empty_matching_network(self):
        s=RealtimeService(['198.51.100.0/24'],self.root)
        s.ingest(line(),EPOCH)
        result=s.tick(EPOCH+61)[0]
        self.assertEqual(result['alerts'],[]);self.assertEqual(result['network_windows'],0)

    def test_paced_replay_fake_clock(self):
        # No wall-clock waiting; never report this as a real N01 measurement.
        rate,duration=3,60
        lines=list(replay_lines([record()],EPOCH,rate,duration))
        path=self.root/'replay.log';path.write_bytes(b''.join(lines))
        oracle=analyze_network_log(path,SUBNET,self.root,ml_mode='v3',enable_br004=False)
        s=RealtimeService(SUBNET,self.root)
        clock=[0.0]
        run=run_replay(s,lines,EPOCH,rate,duration,monotonic=lambda:clock[0],sleep=lambda seconds:clock.__setitem__(0,clock[0]+seconds))
        report=assess(s,run,oracle,rate,duration)
        self.assertTrue(report['no_event_loss']);self.assertTrue(report['batch_equivalent_counts_and_alert_keys'])
        self.assertTrue(report['all_events_admitted_within_duration'])
        self.assertEqual(report['status'],'SMOKE_ONLY');self.assertFalse(report['n01_engine_replay_pass'])
        self.assertGreater(report['expected_alerts'],0)
        self.assertEqual(report['fraction_within_5_seconds'],1.0)
        run['results']=[(w,6.) for w,_ in run['results']]
        self.assertEqual(assess(s,run,oracle,rate,duration)['fraction_within_5_seconds'],0.)
        run['results']=[]
        missing=assess(s,run,oracle,rate,duration)
        self.assertFalse(missing['batch_equivalent_counts_and_alert_keys']);self.assertEqual(missing['fraction_within_5_seconds'],0.)


if __name__=='__main__': unittest.main()
