"""Tests for the explicit Adapter and Strategy boundaries."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from backend.app.analysis.detection.strategies import DetectionStrategy, HybridDetector, create_detection_strategy
from backend.app.input_adapter import JsonlInput, PcapInputAdapter, select_log_input


class FakeStrategy(DetectionStrategy):
    def __init__(self):
        self.calls = []

    def detect(self, profile, windows):
        self.calls.append((profile, windows))
        return dict(alerts=[], analyzed_windows=len(windows), skipped_windows=[])


class DesignPatternTests(TestCase):
    def test_adapter_passthrough(self):
        converter = Mock()
        source = Path('input.log')
        adapter = select_log_input(source.name, None, converter)
        self.assertIsInstance(adapter, JsonlInput)
        self.assertEqual(adapter.prepare(source), source)
        converter.assert_not_called()

    def test_adapter_delegation(self):
        source, output = Path('input.PCAPNG'), Path('conn.log')
        converter = Mock(return_value=4)
        adapter = select_log_input(source.name, output, converter)
        self.assertIsInstance(adapter, PcapInputAdapter)
        self.assertEqual(adapter.prepare(source), output)
        converter.assert_called_once_with(source, output)

    def test_adapter_requires_destination(self):
        with self.assertRaises(ValueError):
            select_log_input('input.pcap', None, Mock())

    def test_context_profiles_and_inbound_rules(self):
        strategy = FakeStrategy()
        network = [{'traffic_direction': 'both'}]
        outbound, inbound = {'traffic_direction': 'outbound'}, {'traffic_direction': 'inbound'}
        with patch('backend.app.analysis.detection.strategies.detect_behavioral_anomalies', return_value=[]) as rules:
            result = HybridDetector(strategy).evaluate(network, [outbound, inbound])
        self.assertEqual(strategy.calls, [('host-outbound', [outbound]), ('network', network)])
        self.assertEqual(rules.call_args_list[1].args[0], [outbound, inbound])
        self.assertEqual(result['host_outbound_windows'], 1)

    def test_factory_rejects_unknown_mode(self):
        with self.assertRaises(ValueError):
            create_detection_strategy('unknown', '.')
