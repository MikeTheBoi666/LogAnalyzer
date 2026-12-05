import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from backend.validation.convert_iot23 import convert, typed_value


HEADER = ('#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\torig_bytes\tresp_bytes\tconn_state\ttunnel_parents   label   detailed-label\n'
          '#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tinterval\tcount\tcount\tstring\tset[string]   string   string\n')
ROW = '1538478769.600293\tTESTUID\t192.0.2.10\t12345\t198.51.100.1\t53\tudp\t-\t78\t0\tS0\t-   Benign   -\n'


class IoT23ConversionTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.input = self.root / 'conn.log.labeled'
        self.output = self.root / 'converted'

    def run_conversion(self, text):
        self.input.write_text(text, encoding='utf-8')
        return convert(self.input, self.output)

    def test_numeric_fields_and_missing_values(self):
        self.run_conversion(HEADER + ROW)
        event = json.loads((self.output / 'conn.log').read_text())
        self.assertEqual(event['id.orig_p'], 12345)
        self.assertEqual(event['resp_bytes'], 0)
        self.assertNotIn('duration', event)
        self.assertNotIn('label', event)
        self.assertNotIn('detailed-label', event)
        self.assertEqual(event['conn_state'], 'S0')

    def test_labels_and_row_alignment(self):
        report = self.run_conversion(HEADER + ROW + ROW.replace('TESTUID', 'TEST2').replace('Benign   -', 'Malicious   PartOfAHorizontalPortScan'))
        labels = json.loads((self.output / 'flow_labels.json').read_text())
        self.assertEqual(report['label_counts'], {'benign': 1, 'malicious': 1})
        self.assertEqual(labels[1]['output_line'], 2)
        self.assertEqual(labels[1]['uid'], 'TEST2')

    def test_det_label_alias(self):
        self.run_conversion(HEADER.replace('detailed-label', 'det_label') + ROW)
        labels = json.loads((self.output / 'flow_labels.json').read_text())
        event = json.loads((self.output / 'conn.log').read_text())
        self.assertEqual(labels[0]['detailed-label'], '-')
        self.assertNotIn('det_label', event)

    def test_detailed_label_alias(self):
        self.run_conversion(HEADER.replace('detailed-label', 'detailed_label') + ROW)
        labels = json.loads((self.output / 'flow_labels.json').read_text())
        self.assertEqual(labels[0]['detailed-label'], '-')

    def test_unsupported_header_reports_columns(self):
        with self.assertRaisesRegex(ValueError, 'missing=.*detailed-label.*columns='):
            self.run_conversion(HEADER.replace('detailed-label', 'unexpected') + ROW)
        self.assertFalse(self.output.exists())

    def test_unknown_not_benign(self):
        report = self.run_conversion(HEADER + ROW.replace('Benign', 'Uncertain'))
        self.assertEqual(report['label_counts'], {'unknown': 1})

    def test_detail_with_spaces(self):
        self.run_conversion(HEADER + ROW.replace('Benign   -', 'Malicious   Example category'))
        labels = json.loads((self.output / 'flow_labels.json').read_text())
        self.assertEqual(labels[0]['detailed-label'], 'Example category')

    def test_bad_row_rejected_without_outputs(self):
        with self.assertRaises(ValueError):
            self.run_conversion(HEADER + ROW + 'broken\n')
        self.assertFalse(self.output.exists())

    def test_refuses_overwrite(self):
        self.run_conversion(HEADER + ROW)
        with self.assertRaises(FileExistsError):
            convert(self.input, self.output)

    def test_types(self):
        self.assertIs(typed_value('T', 'bool'), True)
        self.assertEqual(typed_value('(empty)', 'set[string]'), [])
        with self.assertRaises(ValueError):
            typed_value('NaN', 'time')


if __name__ == '__main__':
    unittest.main()
