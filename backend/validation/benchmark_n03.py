"""N03 proof-of-extension: experimental GZIP adapter; no API registration."""
import argparse
import gzip
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from backend.app.input_adapter import LogInput
from backend.app.analysis.analysis_service import analyze_network_log


class GzipInputAdapter(LogInput):
    def __init__(self, output):
        self.output = output

    def prepare(self, source):
        with gzip.open(source, 'rb') as src, self.output.open('wb') as dst:
            shutil.copyfileobj(src, dst)
        return self.output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=Path('/validation_fixtures/test_conn.log'))
    parser.add_argument('--model-dir', type=Path, default=Path('/app/models'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    options = dict(local_subnets=['192.0.2.0/24'], model_dir=args.model_dir, ml_mode='v3', enable_br004=True)
    with TemporaryDirectory() as temp:
        root = Path(temp)
        compressed = root / 'conn.log.gz'
        with args.input.open('rb') as src, gzip.open(compressed, 'wb') as dst:
            shutil.copyfileobj(src, dst)
        prepared = GzipInputAdapter(root / 'conn.log').prepare(compressed)
        baseline = analyze_network_log(args.input, **options)
        extended = analyze_network_log(prepared, **options)
        result = dict(NFR='N03 - Maintainability', adapter='GzipInputAdapter',
                      identical_input=args.input.read_bytes() == prepared.read_bytes(),
                      identical_summary=baseline['summary'] == extended['summary'],
                      identical_alerts=baseline['alerts'] == extended['alerts'],
                      identical_ml_statistics=baseline['ml_statistics'] == extended['ml_statistics'],
                      valid_events=extended['summary']['valid_events'], hybrid_events=extended['summary']['hybrid_events'])
        result['pass'] = all(result[key] for key in ('identical_input', 'identical_summary', 'identical_alerts', 'identical_ml_statistics'))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))
    if not result['pass']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
