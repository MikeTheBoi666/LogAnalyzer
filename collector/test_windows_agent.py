import json
import unittest
from unittest.mock import patch
from windows_agent import conn_line, selected, validate_subnet, capture_filter, parse_interfaces, resolve_interface, network_subnets, capture_args, enumerate_interfaces, windows_inventory


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.host = '192.168.1.16'
        self.row = {'ts': 123.5, 'uid': 'C1', 'id.orig_h': self.host,
            'id.resp_h': '192.0.2.10', 'id.orig_p': 50000, 'id.resp_p': 443,
            'proto': 'tcp', 'conn_state': 'SF', 'duration': .5,
            'orig_bytes': 123, 'resp_bytes': 456, 'history': 'ShADadFf'}

    def test_keep_only_connection_metadata(self):
        row = json.loads(conn_line(json.dumps(self.row).encode(), self.host))
        self.assertEqual(row['ts'], 123.5)
        self.assertEqual(row['orig_bytes'], 123)
        self.assertNotIn('history', row)
        self.assertEqual(row['conn_state'], 'SF')

    def test_other_records_and_other_hosts_filtered(self):
        for raw in [b'not json', b'{"ts": 2, "query": "example.com"}',
                    json.dumps(self.row).encode()]:
            self.assertIsNone(conn_line(raw, '192.168.1.99'))

    def test_direction(self):
        self.row['id.orig_h'], self.row['id.resp_h'] = self.row['id.resp_h'], self.host
        self.assertIsNotNone(conn_line(json.dumps(self.row).encode(), self.host))

    def test_capture_filter_all_ports(self):
        self.assertEqual(capture_filter(self.host), 'ip and host 192.168.1.16')

    def test_interfaces_match_guid(self):
        guid = '12345678-1234-1234-1234-123456789abc'
        device = r'\Device\NPF_{' + guid.upper() + '}'
        lines = f'5. {device} (Wi-Fi)\n6. extcap (Remote)\n7. \\Device\\NPF_Loopback (Loopback)'
        rows = parse_interfaces(lines, [{'guid':guid, 'name':'Wi-Fi', 'ip':self.host}, {'guid':'unknown', 'ip':'10.0.0.2'}])
        self.assertEqual(rows, [{'number':5, 'device':device, 'name':'Wi-Fi', 'host_ip':self.host}])
        command = {'capture_interface':dict(rows[0], device=device.lower()), 'local_subnets':['192.168.1.0/24']}
        self.assertEqual(resolve_interface(command, [dict(rows[0], number=2)])['number'], 2)
        with self.assertRaises(ValueError): resolve_interface(command, [dict(rows[0], host_ip='192.168.1.17')])
        with self.assertRaises(ValueError): resolve_interface(dict(command, local_subnets=['192.0.2.0/24']), rows)

    def test_network_filter_and_promiscuous_mode(self):
        subnets = ['192.168.1.0/24', '10.0.0.0/24']
        self.assertEqual(capture_filter(None, 'network', subnets), 'ip and (net 192.168.1.0/24 or net 10.0.0.0/24)')
        self.assertNotIn('-p', capture_args('dumpcap', 'dev', None, 'network', subnets))
        self.assertIn('-p', capture_args('dumpcap', 'dev', self.host))
        for bad in [[], ['bad'], ['::/0']]:
            with self.assertRaises(ValueError): capture_filter(None, 'network', bad)

    def test_network_includes_other_hosts_and_excludes_unrelated(self):
        nets = network_subnets(['192.168.1.0/24'])
        for host in ['192.168.1.20', '192.168.1.21']:
            self.row['id.orig_h'] = host
            raw = json.dumps(self.row).encode()
            self.assertIsNone(conn_line(raw, self.host))
            self.assertIsNotNone(conn_line(raw, None, 'network', nets))
        self.row['id.orig_h'] = '198.51.100.10'
        self.assertIsNone(conn_line(json.dumps(self.row).encode(), None, 'network', nets))
        self.row['id.resp_h'] = '192.168.1.20'
        self.assertIsNotNone(conn_line(json.dumps(self.row).encode(), None, 'network', nets))

    def test_mirror_interface_without_ipv4(self):
        guid = '12345678-1234-1234-1234-123456789abc'
        device = r'\Device\NPF_{' + guid + '}'
        entries = parse_interfaces(f'2. {device} (Mirror)', [{'guid':guid, 'name':'Mirror', 'ip':None}])
        self.assertEqual(len(entries), 1)
        self.assertIsNone(entries[0]['host_ip'])
        command = {'capture_interface':entries[0], 'local_subnets':['192.168.1.0/24'], 'capture_scope':'network'}
        self.assertEqual(resolve_interface(command, entries), entries[0])
        with self.assertRaises(ValueError): resolve_interface(dict(command, capture_scope='host'), entries)

    def test_windows_inventory_no_dumpcap_on_refresh(self):
        adapter = {'guid':'12345678-1234-1234-1234-123456789abc',
                   'name':'Wi-Fi', 'ip':self.host, 'index':12}
        with patch('windows_agent.subprocess.check_output', return_value=json.dumps([adapter])) as run:
            for _ in range(3):
                entries = enumerate_interfaces('dumpcap.exe')
                self.assertEqual(entries[0]['name'], 'Wi-Fi')
                self.assertEqual(entries[0]['host_ip'], self.host)
                self.assertEqual(entries[0]['device'], r'\Device\NPF_{12345678-1234-1234-1234-123456789abc}')
                self.assertEqual(entries[0]['number'], 1)
            self.assertEqual(run.call_count, 3)
            for call in run.call_args_list:
                self.assertEqual(call.args[0][0], 'powershell.exe')
                self.assertNotIn('dumpcap.exe', call.args[0])

    def test_windows_inventory_mirror_alias_and_stable_guid(self):
        a = {'guid':'12345678-1234-1234-1234-123456789abc', 'name':'Wi-Fi', 'ip':self.host, 'index':8}
        mirror = {'guid':'abcdef12-1234-1234-1234-123456789abc', 'name':'Mirror', 'ip':None, 'index':2}
        entries = windows_inventory([a, mirror, dict(a, ip='192.168.1.17'), a, {'guid':'bad'}])
        self.assertEqual([x['number'] for x in entries], [1,2,2])
        self.assertIsNone(entries[0]['host_ip'])
        command = {'capture_scope':'network','capture_interface':entries[0],'local_subnets':['192.168.1.0/24']}
        self.assertEqual(resolve_interface(command, windows_inventory([mirror]))['device'], entries[0]['device'])
        self.assertEqual(windows_inventory([]), [])

    def test_only_requested_session(self):
        command = {'running': True, 'mode': 'windows_live', 'session_id': 'a'}
        self.assertTrue(selected(command, 'a'))
        self.assertFalse(selected(command, 'b'))
        self.assertFalse(selected(dict(command, mode='http_push'), 'a'))
        self.assertFalse(selected(dict(command, running=False), 'a'))

    def test_subnets_and_ipv4(self):
        validate_subnet({'local_subnets': ['192.168.1.0/24']}, self.host)
        with self.assertRaises(ValueError):
            validate_subnet({'local_subnets': ['192.0.2.0/24']}, self.host)



if __name__ == '__main__': unittest.main()
