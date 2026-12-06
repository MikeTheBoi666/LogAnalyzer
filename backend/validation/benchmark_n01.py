"""Paced JSONL replay: N01 engine-only benchmark, not live capture or HTTP latency."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import platform
import sklearn

from backend.app.analysis.analysis_service import analyze_network_log
from backend.app.analysis.realtime.realtime_service import RealtimeService
from backend.app.analysis.parsers.connection_parser import normalize_connection


def load_source(path):
    """Use valid raw Zeek records, preserving attributes other than ts and uid."""
    records = []
    digest = sha256()
    with Path(path).open('rb') as f:
        for line in f:
            digest.update(line)
            if not line.strip():
                continue
            record = json.loads(line.decode('utf-8'))
            normalize_connection(record)
            records.append(record)
    if not records:
        raise ValueError('Replay source is empty')
    return records, digest.hexdigest()


def replay_lines(records, epoch, rate, duration):
    for i in range(rate * duration):
        # Re-time the original records to a controlled, minute-aligned load.
        record = dict(records[i % len(records)], ts=epoch+i/rate, uid=f'replay-{i}')
        yield (json.dumps(record, separators=(',', ':'), allow_nan=False)+'\n').encode()


def alert_key(alert):
    return (alert['analysis_scope'], alert['host_ip'], alert['traffic_direction'],
            alert['window_start'], alert['window_end'])


def run_replay(service, lines, epoch, rate, duration, *, monotonic=time.monotonic,
               sleep=time.sleep, on_window=None):
    """Real paced schedule; deadline measured at result delivery to this caller.

    Injectable clock enables fast tests only; CLI uses real monotonic time.
    Tick on idle periods as well as ingestion. Delayed ingestion is measured,
    never hidden by shifting future scheduled arrival times.
    """
    expected_events = rate * duration
    if len(lines) != expected_events:
        raise ValueError('Wrong replay workload size')
    base = monotonic()
    results = []
    lag_max = 0.0
    lag_sum = 0.0
    admitted_by_end = 0

    def now():
        return epoch + monotonic() - base

    def deliver(closed):
        # Actual timestamp when results become available to the consumer.
        observed = monotonic() - base
        for window in closed:
            delay = observed - (window['window_end_epoch'] - epoch)
            results.append((window, max(0.0, delay)))
            if on_window is not None:
                on_window(window, max(0.0, delay))

    def wait_until(target):
        while True:
            deliver(service.tick(now()))
            remaining = target - monotonic()
            if remaining <= 0:
                break
            sleep(min(remaining, .05))

    for i, line in enumerate(lines):
        scheduled = base+i/rate
        wait_until(scheduled)
        deliver(service.ingest(line, now()))
        completed = monotonic()
        lag = max(0.0, completed-scheduled)
        lag_max = max(lag_max, lag)
        lag_sum += lag
        admitted_by_end += completed <= base+duration
    ingress_elapsed = monotonic()-base
    deliver(service.finish_input(now()))
    # Even the last complete minute is sealed at its regular deadline.
    wait_until(base+duration+service.windows.allowed_lateness+.01)
    return dict(results=results, ingress_elapsed_seconds=ingress_elapsed,
                total_elapsed_seconds=monotonic()-base,
                events_admitted_by_end=admitted_by_end,
                max_ingest_lag_seconds=lag_max,
                mean_ingest_lag_seconds=lag_sum/expected_events)


def assess(service, run, oracle, rate, duration):
    stats = service.statistics()
    expected = {alert_key(a) for a in oracle['alerts']}
    received = {}
    duplicates = 0
    closed = []
    ml = {p:dict(input_windows=0,analyzed_windows=0,skipped_windows=0,alerts=0)
          for p in ('network','host-outbound')}
    for window, delay in run['results']:
        for a in window['alerts']:
            key = alert_key(a)
            duplicates += key in received
            received[key] = delay
        for profile in ml:
            for k in ml[profile]:
                ml[profile][k] += window['ml_statistics'][profile][k]
        closed.append(dict(window_end_epoch=window['window_end_epoch'],
                           events=window['event_count'], alerts=len(window['alerts']),
                           delivery_latency_seconds=delay))
    actual = set(received)
    # Missing oracle alerts count as not delivered on time, rather than vanishing
    # from the denominator. The oracle is batch equivalence, not attack labels.
    on_time = sum(key in received and received[key] <= 5 for key in expected)
    fraction = on_time/len(expected) if expected else None
    n = rate*duration
    loss_free = (stats['valid_events']==stats['accepted']==stats['processed_events']==n
                 and stats['invalid_rows']==stats['late']==stats['future']==stats['buffered_events']==0
                 and stats['closed_windows']==duration//60 and not stats['failed'])
    matches = (actual==expected and duplicates==0 and ml==oracle['ml_statistics']
               and sum(w['behavioral_alerts'] for w,_ in run['results'])==oracle['summary']['behavioral_alerts'])
    paced = run['events_admitted_by_end']==n
    target = rate==50 and duration==600
    passed = target and loss_free and matches and paced and fraction is not None and fraction>=.95
    status = ('PASS_ENGINE_REPLAY' if passed else 'SMOKE_ONLY' if not target
              else 'INCONCLUSIVE_NO_ALERTS' if fraction is None and loss_free and matches and paced else 'FAIL')
    return dict(status=status, n01_engine_replay_pass=passed, rate_events_per_second=rate,
                duration_seconds=duration, scheduled_events=n, statistics=stats,
                expected_alerts=len(expected), delivered_alerts=len(actual),
                missing_alerts=len(expected-actual), unexpected_alerts=len(actual-expected),
                duplicate_alerts=duplicates, alerts_within_5_seconds=on_time,
                fraction_within_5_seconds=fraction,
                max_alert_latency_seconds=max(received.values(),default=None),
                no_event_loss=loss_free, batch_equivalent_counts_and_alert_keys=matches,
                all_events_admitted_within_duration=paced, ml_statistics=ml, windows=closed,
                **{k:v for k,v in run.items() if k!='results'})


def benchmark(args):
    if args.rate <= 0 or args.duration_seconds <= 0 or args.duration_seconds % 60:
        raise ValueError('Positive rate; duration must be a positive multiple of 60 seconds')
    if args.rate*args.duration_seconds > 1000000:
        raise ValueError('Benchmark workload exceeds 1,000,000 events')
    records, digest = load_source(args.input)
    epoch = int(time.time())//60*60
    # Build the workload and batch oracle outside the measured interval.
    lines = list(replay_lines(records,epoch,args.rate,args.duration_seconds))
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'replay.jsonl'
        with path.open('wb') as f:
            f.writelines(lines)
        oracle = analyze_network_log(path,args.subnet,args.model_dir,ml_mode='v3',enable_br004=False)
    service = RealtimeService(args.subnet,args.model_dir,enable_br004=False,
                              allowed_lateness=args.allowed_lateness)
    print(f"Starting paced replay: {len(lines)} events, {args.rate}/s, {args.duration_seconds} s", flush=True)
    def progress(window, delay):
        elapsed = window["window_end_epoch"]-epoch
        print(f"Window {elapsed//60}/{args.duration_seconds//60}: "
              f"{window['event_count']} events, {len(window['alerts'])} alerts, "
              f"delivery latency {delay:.3f} s", flush=True)
    run = run_replay(service,lines,epoch,args.rate,args.duration_seconds,on_window=progress)
    report = assess(service,run,oracle,args.rate,args.duration_seconds)
    report.update(schema='n01-engine-replay-1', input=str(args.input), source_sha256=digest,
                  source_events=len(records), subnets=args.subnet, logical_epoch=epoch,
                  allowed_lateness_seconds=args.allowed_lateness,
                  environment=dict(python=platform.python_version(), sklearn=sklearn.__version__, platform=platform.platform()),
                  models={p:dict(sha256=m[2],threshold=m[1],version=m[3]) for p,m in service.models.items()},
                  note='Paced replay in one process, with rewritten timestamps and repeated records as needed. Models and batch oracle prepared outside timing. No live Zeek, API, database or browser latency; alert keys/counts are not ground-truth attack labels.')
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in ('windows','models')},indent=2))
    print('Saved:',args.output)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--subnet',action='append',required=True)
    parser.add_argument('--model-dir',type=Path,default=Path('backend/models'))
    parser.add_argument('--rate',type=int,default=50)
    parser.add_argument('--duration-seconds',type=int,default=600)
    parser.add_argument('--allowed-lateness',type=float,default=1.0)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=benchmark(args)
    if args.rate==50 and args.duration_seconds==600 and not report['n01_engine_replay_pass']:
        raise SystemExit(1)


if __name__=='__main__':
    main()
