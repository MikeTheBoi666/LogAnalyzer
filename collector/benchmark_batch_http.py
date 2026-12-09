"""Local N02/N04 HTTP benchmark with a read-only history check."""
import argparse
import json
from pathlib import Path
from time import perf_counter

if __package__:
    from .benchmark_realtime_http import call, oracle
else:
    from benchmark_realtime_http import call, oracle


def history_ids(base):
    history = call(base, '/api/logs')
    return {key: sorted(str(item['id']) for item in history[key]) for key in ('logs', 'alerts')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=Path('validation_fixtures/test_conn.log'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    base, subnet = 'http://127.0.0.1:5173', '192.0.2.0/24'
    rows = args.input.read_bytes().splitlines(keepends=True)
    if len(rows) < 10000:
        parser.error('Synthetic fixture must contain at least 10000 rows')
    before = history_ids(base)
    results = {'N02': [], 'N04': {}}
    for i in range(5):
        start = perf_counter()
        summary = oracle(base, rows[:10000], subnet)['summary']
        elapsed = perf_counter() - start
        valid, invalid = summary['valid_events'], summary['discarded_rows']
        results['N02'].append(dict(run=i+1, seconds=elapsed, valid_events=valid,
                                   invalid_rows=invalid, **{'pass': elapsed <= 60 and valid == 10000 and invalid == 0}))
    summary = oracle(base, rows[:9500] + [b'{invalid json\n'] * 500, subnet)['summary']
    valid, invalid = summary['valid_events'], summary['discarded_rows']
    results['N04'] = dict(valid_events=valid, invalid_rows=invalid, **{'pass': valid == 9500 and invalid == 500})
    after = history_ids(base)
    results['history_unchanged'] = before == after
    results['pass'] = all(row['pass'] for row in results['N02']) and results['N04']['pass'] and results['history_unchanged']
    results['note'] = 'Local HTTP proxy (no API authentication); synthetic input; no concurrent history changes allowed; no save or delete performed. No rendering or persistence timing.'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2), encoding='utf-8')
    print(json.dumps(results, indent=2))
    if not results['pass']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
