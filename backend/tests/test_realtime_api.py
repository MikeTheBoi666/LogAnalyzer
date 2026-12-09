"""Realtime API integration with disposable models; independent of production settings."""
import json
from pathlib import Path
import sys
import time
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

# Same import strategy as test_api_integration.py, in Docker and on Windows.
backend_dir = Path(__file__).resolve().parents[1]
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))
import app.main as main_module
from app.realtime_manager import RealtimeSessionManager, MAX_CHUNK_BYTES
if __package__:
    from . import test_runtime_iforest_v3 as fixtures
else:
    import test_runtime_iforest_v3 as fixtures


def line(ts=None, index=0):
    return (json.dumps({'ts': time.time() if ts is None else ts, 'uid': f'test-{index}',
        'id.orig_h': '192.168.1.10', 'id.orig_p': 50000 + index,
        'id.resp_h': '198.51.100.25', 'id.resp_p': 1000 + index,
        'proto': 'tcp', 'duration': .05, 'orig_bytes': 64, 'resp_bytes': 0,
        'conn_state': 'S0'}) + '\n').encode()


class TestRealtimeApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RuntimeV3Tests.setUpClass()
        cls.addClassCleanup(fixtures.RuntimeV3Tests.tearDownClass)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.spool = Path(self.tmp.name)
        self.manager = RealtimeSessionManager(fixtures.RuntimeV3Tests.root, main_module._format_hybrid_events, self.spool)
        context = patch.object(main_module, '_REALTIME_MANAGER', self.manager)
        context.start(); self.addCleanup(context.stop)
        auth = patch.dict("os.environ", {"LOG_ANALYZER_API_TOKEN": "a" * 64})
        auth.start(); self.addCleanup(auth.stop)
        self.client = TestClient(main_module.app, headers={"X-API-Token": "a" * 64})
        self.addCleanup(self.client.close)
        self.addCleanup(self.manager.stop_session, False)
        self.adapter = {'number': 5, 'device': r'\Device\NPF_{12345678-1234-1234-1234-123456789abc}',
                        'name': 'Wi-Fi', 'host_ip': '192.168.1.10'}
        self.adapter_key = self.adapter['device'].lower() + '|' + self.adapter['host_ip']
        self.assertEqual(self.client.post('/api/realtime/interfaces', json=[self.adapter], headers={'X-Local-Collector':'1'}).status_code, 200)

    def start(self, mode='http_push', **other):
        if mode == 'windows_live': other.setdefault('interface', self.adapter_key)
        res = self.client.post('/api/realtime/start', data={'mode': mode, 'local_subnets': '192.168.1.0/24', **other},
                               headers={'X-Local-Capture': '1'} if mode == 'windows_live' else {})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertTrue(res.json()['running'])
        return res.json()['session_id']

    def push(self, sid, content):
        return self.client.post('/api/realtime/ingest', content=content, headers={'X-Realtime-Session': sid})

    def status(self):
        return self.client.get('/api/realtime/status').json()

    def stop(self, flush=True):
        res = self.client.post('/api/realtime/stop', params={'flush': str(flush).lower()})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertFalse(res.json()['running'])
        return res.json()

    def wait_count(self, count):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            body = self.status()
            if body['statistics']['valid_events'] == count:
                return body
            time.sleep(.025)
        self.fail(f'Expected {count} events; status={self.status()}')

    def test_windows_start_requires_explicit_dashboard_header(self):
        res = self.client.post('/api/realtime/start', data={
            'mode': 'windows_live', 'local_subnets': '192.168.1.0/24'})
        self.assertEqual(res.status_code, 403)
        self.assertFalse(self.status()['running'])

    def test_windows_capture_interface(self):
        self.assertTrue(self.status()['agent_available'])
        self.assertEqual(self.status()['capture_interfaces'][0]['number'], 5)
        self.start('windows_live')
        self.assertEqual(self.status()['capture_interface']['key'], self.adapter_key)
        self.assertEqual(self.client.get('/api/realtime/collector').json()['capture_interface']['host_ip'], '192.168.1.10')
        self.stop()
        for iface, subnet in [('invalid', '192.168.1.0/24'), (self.adapter_key, '192.0.2.0/24')]:
            res = self.client.post('/api/realtime/start', data={'mode':'windows_live', 'local_subnets':subnet, 'interface':iface}, headers={'X-Local-Capture':'1'})
            self.assertEqual(res.status_code, 422, res.text)
        self.start('http_push')
        self.assertIsNone(self.status()['capture_interface'])

    def test_network_capture_scope_and_multiple_hosts(self):
        sid = self.start('windows_live', capture_scope='network', network_authorized='true')
        command = self.client.get('/api/realtime/collector').json()
        self.assertEqual(command['capture_scope'], 'network')
        self.assertEqual(self.status()['capture_scope'], 'network')
        self.assertEqual(self.client.post('/api/realtime/collector', json={'state':'capturing'}, headers={'X-Realtime-Session':sid}).status_code, 200)
        now = time.time()
        rows = b''.join(line(now, i) + line(now, i).replace(b'192.168.1.10', b'192.168.1.20') for i in range(18))
        self.assertEqual(self.push(sid, rows).status_code, 200)
        out = self.stop()
        self.assertEqual(out['statistics']['processed_events'], 36)
        self.assertEqual(out['closed_windows'][0]['network_windows'], 1)
        self.assertEqual(out['closed_windows'][0]['host_windows'], 2)
        self.assertEqual({a['host_ip'] for a in out['alerts'] if 'BR-001' in a['rule_ids']}, {'192.168.1.10', '192.168.1.20'})
        self.assertTrue(all(a['capture_scope'] == 'network' for a in out['alerts']))
        self.start('http_push')
        self.assertIsNone(self.status()['capture_scope'])

    def test_network_capture_requires_consent_and_ipv4(self):
        payload = {'mode':'windows_live', 'local_subnets':'192.168.1.0/24', 'interface':self.adapter_key, 'capture_scope':'network'}
        headers = {'X-Local-Capture':'1'}
        self.assertEqual(self.client.post('/api/realtime/start', data=payload, headers=headers).status_code, 422)
        self.assertEqual(self.client.post('/api/realtime/start', data=dict(payload, network_authorized='true', local_subnets='::/0'), headers=headers).status_code, 422)
        self.assertEqual(self.client.post('/api/realtime/start', data=dict(payload, capture_scope='unknown'), headers=headers).status_code, 422)
        self.assertFalse(self.status()['running'])

    def test_mirror_without_ipv4_only_in_network_mode(self):
        mirror = dict(self.adapter, host_ip=None, name='Mirror')
        self.assertEqual(self.client.post('/api/realtime/interfaces', json=[mirror], headers={'X-Local-Collector':'1'}).status_code, 200)
        entry = self.status()['capture_interfaces'][0]
        self.assertIsNone(entry['host_ip'])
        data = {'mode':'windows_live', 'local_subnets':'192.168.1.0/24', 'interface':entry['key']}
        self.assertEqual(self.client.post('/api/realtime/start', data=data, headers={'X-Local-Capture':'1'}).status_code, 422)
        self.start('windows_live', interface=entry['key'], capture_scope='network', network_authorized='true')
        self.assertIsNone(self.status()['capture_interface']['host_ip'])

    def test_inventory_permissions_and_validation(self):
        self.assertEqual(self.client.post('/api/realtime/interfaces', json=[self.adapter]).status_code, 403)
        for row in [dict(self.adapter, device='bad'), dict(self.adapter, host_ip='127.0.0.1'), dict(self.adapter, number=0)]:
            self.assertEqual(self.client.post('/api/realtime/interfaces', json=[row], headers={'X-Local-Collector':'1'}).status_code, 422)
        self.assertEqual(self.client.post('/api/realtime/interfaces', json=[self.adapter]*2, headers={'X-Local-Collector':'1'}).status_code, 422)

    def test_expired_inventory(self):
        self.manager._interfaces_at -= 31
        self.assertFalse(self.status()['agent_available'])
        self.assertEqual(self.status()['capture_interfaces'], [])
        res = self.client.post('/api/realtime/start', data={'mode':'windows_live','local_subnets':'192.168.1.0/24','interface':self.adapter_key}, headers={'X-Local-Capture':'1'})
        self.assertEqual(res.status_code, 409)

    def test_windows_agent_lifecycle(self):
        sid = self.start('windows_live')
        self.assertEqual(self.status()['collector']['state'], 'waiting')
        command = self.client.get('/api/realtime/collector').json()
        self.assertEqual(command['session_id'], sid)
        self.assertEqual(command['mode'], 'windows_live')
        self.assertEqual(self.push(sid, line()).status_code, 409)
        report = {'state': 'capturing', 'captured_bytes': 123, 'zeek_records': 1}
        self.assertEqual(self.client.post('/api/realtime/collector', json=report,
            headers={'X-Realtime-Session': 'stale'}).status_code, 409)
        self.assertEqual(self.client.post('/api/realtime/collector', json=report,
            headers={'X-Realtime-Session': sid}).status_code, 200)
        self.assertEqual(self.status()['collector']['captured_bytes'], 123)
        self.assertEqual(self.push(sid, line()).status_code, 200)
        self.assertEqual(self.stop()['statistics']['processed_events'], 1)
        self.assertEqual(self.client.post('/api/realtime/collector', json=report,
            headers={'X-Realtime-Session': sid}).status_code, 409)

    def test_windows_agent_error_is_visible(self):
        sid = self.start('windows_live')
        res = self.client.post('/api/realtime/collector',
            json={'state': 'error', 'message': 'Test errore locale'},
            headers={'X-Realtime-Session': sid})
        self.assertEqual(res.status_code, 200)
        self.assertFalse(self.status()['running'])
        self.assertEqual(self.status()['error'], 'Test errore locale')

    def test_replay_does_not_activate_windows_agent(self):
        sid = self.start('http_push')
        self.assertEqual(self.client.get('/api/realtime/collector').json()['mode'], 'http_push')
        res = self.client.post('/api/realtime/collector', json={'state':'capturing'},
            headers={'X-Realtime-Session':sid})
        self.assertEqual(res.status_code, 409)

    def test_http_lifecycle_alert_and_recent(self):
        sid = self.start()
        ts = time.time()
        res = self.push(sid, b''.join(line(ts, i) for i in range(18)))
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()['statistics']['accepted'], 18)
        self.assertEqual(len(self.status()['recent_events']), 18)
        self.assertEqual(len({r['id'] for r in self.status()['recent_events']}), 18)
        stopped = self.stop()
        self.assertEqual(stopped['statistics']['closed_windows'], 1)
        self.assertEqual(stopped['statistics']['processed_events'], 18)
        self.assertTrue(stopped['alerts'])
        self.assertIn('partial_window', stopped['closed_windows'][0])
        self.assertTrue(all(a['realtime_session_id'] == sid for a in stopped['alerts']))
        self.assertTrue(any('BR-001' in a['rule_ids'] for a in stopped['alerts']))

    def test_spool_append_partial_and_skip_existing(self):
        path = self.spool / 'conn.log'
        path.write_bytes(line(0))
        sid = self.start('spool_tail', spool_path=str(path))
        self.assertEqual(self.push(sid, line()).status_code, 409)
        data = line()
        with path.open('ab') as f: f.write(data[:12])
        time.sleep(.2)
        self.assertEqual(self.status()['statistics']['valid_events'], 0)
        with path.open('ab') as f: f.write(data[12:])
        body = self.wait_count(1)
        self.assertEqual(len(body['recent_events']), 1)
        self.assertEqual(self.stop()['statistics']['processed_events'], 1)

    def test_spool_created_after_start(self):
        path = self.spool / 'conn.log'
        self.start('spool_tail')
        path.write_bytes(line())
        self.wait_count(1)
        self.assertEqual(self.stop()['statistics']['valid_events'], 1)

    def test_reject_stale_session_and_duplicate_start(self):
        first = self.start()
        self.assertEqual(self.client.post('/api/realtime/start', data={'mode': 'http_push', 'local_subnets':'192.168.1.0/24'}).status_code,409)
        self.stop(False)
        second = self.start()
        self.assertNotEqual(first, second)
        self.assertEqual(self.push(first, line()).status_code, 409)
        self.assertEqual(self.push(second, line()).status_code, 200)
        self.assertEqual(self.status()['statistics']['valid_events'], 1)

    def test_invalid_requests_and_bounded_body(self):
        self.assertEqual(self.client.post('/api/realtime/start',data={'mode':'http_push','local_subnets':'bad'}).status_code,422)
        self.assertEqual(self.client.post('/api/realtime/start',data={'mode':'spool_tail','local_subnets':'192.168.1.0/24','spool_path':str(self.spool.parent/'secret.log')}).status_code,422)
        sid = self.start()
        self.assertEqual(self.push(sid, b'x'*(MAX_CHUNK_BYTES+1)).status_code,413)
        self.assertEqual(self.push(sid, line()[:-1]).status_code,422)
        self.assertEqual(self.client.post('/api/realtime/ingest',content=line()).status_code,409)
        self.assertEqual(self.push(sid, b'{bad}\n').status_code,200)
        self.assertEqual(self.status()['statistics']['invalid_rows'],1)

    def test_late_event_and_manual_stop_pending(self):
        sid = self.start()
        self.assertEqual(self.push(sid,line(time.time()-120)+line()).status_code,200)
        stats = self.status()['statistics']
        self.assertEqual((stats['valid_events'],stats['accepted'],stats['late']),(2,1,1))
        self.assertEqual(self.stop(False)['statistics']['pending_unprocessed_on_stop'],1)

    def test_ticker_closes_window_without_new_ingest(self):
        sid = self.start()
        ts = time.time()
        self.assertEqual(self.push(sid,line(ts)).status_code,200)
        deadline = (int(ts)//60+1)*60 + 1.01
        with patch.object(self.manager,'_now_locked', return_value=deadline):
            end = time.monotonic()+3
            while time.monotonic()<end and not self.status()['closed_windows']:
                time.sleep(.025)
            windows = self.status()['closed_windows']
            self.assertEqual(len(windows),1)
            self.assertFalse(windows[0]['partial_window'])
            self.stop(False)

    def test_recent_history_is_bounded_and_unique(self):
        sid = self.start()
        row = line()
        self.assertEqual(self.push(sid,row*110).status_code,200)
        recent = self.status()['recent_events']
        self.assertEqual(len(recent),100)
        self.assertEqual(len({r['id'] for r in recent}),100)
        self.assertEqual(self.status()['statistics']['valid_events'],110)


if __name__ == '__main__':
    unittest.main()
