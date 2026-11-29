"""Reproducible batch benchmark for NFR N02 (10,000 events in <= 60s).

The script constructs a dataset BEFORE starting the timer, then measures:
- parse: JSON Lines ingestion/normalization
- features: ingestion plus host/network feature extraction
- full: unified Analysis Layer, including two trained ML models and rules

It does NOT measure upload, HTTP, frontend or PostgreSQL. Report these separately.
"""

import argparse
import json
import math
from pathlib import Path
import statistics
import tempfile
from time import perf_counter


def create_fixed_size_log(source: Path, destination: Path, target: int) -> int:
    """Repeat known-valid Zeek JSON records to make EXACTLY target lines.

    Duplicates are acceptable in a performance fixture, but NOT for
    estimating real-world accuracy or network behavior distributions.
    """
    if target < 1:
        raise ValueError("target must be positive")
    valid_records = []
    with source.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed input at line {line_number}") from exc
            if not isinstance(obj, dict) or not (
                isinstance(obj.get("ts"), (int, float))
                and obj.get("id.orig_h")
                and obj.get("id.resp_h")
            ):
                raise ValueError(f"Source has non-Zeek connection record at line {line_number}")
            valid_records.append(line.rstrip("\r\n"))
            if len(valid_records) == target:
                break
    if not valid_records:
        raise ValueError("Source file has no valid records")
    with destination.open("w", encoding="utf-8", newline="\n") as output:
        for index in range(target):
            output.write(valid_records[index % len(valid_records)] + "\n")
    return target


def summarize(times: list[float], threshold: float) -> dict:
    if not times:
        raise ValueError("No measured runs")
    ordered = sorted(times)
    return {
        "runs": len(times),
        "seconds": [round(v, 6) for v in times],
        "median_seconds": round(statistics.median(times), 6),
        "min_seconds": round(min(times), 6),
        "max_seconds": round(max(times), 6),
        "approx_p95_seconds": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 6),
        "all_runs_within_limit": all(v <= threshold for v in times),
        "seconds_limit": threshold,
    }


def run_mode(mode: str, file_path: Path, subnets: list[str], model_dir: Path, records: int) -> dict:
    """Run one timed operation. Return timing and validity diagnostics."""
    from backend.app.analysis.parsers.connection_parser import parse_connection_log

    if mode == "full":
        from backend.app.analysis.analysis_service import analyze_network_log
        start = perf_counter()
        result = analyze_network_log(file_path, local_subnets=subnets, model_dir=model_dir)
        elapsed = perf_counter() - start
        summary = result["summary"]
        if summary.get("valid_events") != records or summary.get("invalid_rows") != 0:
            raise AssertionError(f"Unexpected full-analysis counts: {summary}")
        return {"seconds": elapsed, "valid_events": records, "invalid_rows": 0,
                "hybrid_events": summary.get("hybrid_events")}

    start = perf_counter()
    events, malformed = parse_connection_log(file_path)
    if mode == "features":
        from backend.app.analysis.features.network_features import extract_network_and_host_features
        network_windows, host_windows = extract_network_and_host_features(
            events, local_subnets=subnets, window_seconds=60
        )
    elif mode != "parse":
        raise ValueError(f"Unknown benchmark mode: {mode}")
    elapsed = perf_counter() - start

    if len(events) != records or len(malformed) != 0:
        raise AssertionError(
            f"Parser returned {len(events)} valid / {len(malformed)} malformed, expected {records} / 0"
        )
    details = {"seconds": elapsed, "valid_events": len(events), "invalid_rows": len(malformed)}
    if mode == "features":
        details["network_windows"] = len(network_windows)
        details["host_windows"] = len(host_windows)
    return details


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Valid Zeek JSONL file")
    parser.add_argument("--subnet", required=True, action="append", help="Local subnet; repeat if needed")
    parser.add_argument("--records", type=int, default=10_000)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--seconds-limit", type=float, default=60.0)
    parser.add_argument("--mode", choices=("parse", "features", "full", "all"), default="all")
    parser.add_argument("--model-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if args.runs < 1 or args.warmups < 0 or args.seconds_limit <= 0:
        parser.error("runs must be >=1, warmups >=0, seconds-limit >0")

    modes = ("parse", "features", "full") if args.mode == "all" else (args.mode,)
    report = {
        "benchmark": "NFR N02 - batch processing",
        "measurement_boundary": {
            "parse": "file ingestion and normalization",
            "features": "file ingestion, normalization, network/host feature extraction",
            "full": "complete Python Analysis Layer, two ML models, rules and correlation",
            "excluded": ["HTTP upload", "React rendering", "PostgreSQL persistence"],
        },
        "source": str(args.input),
        "records": args.records,
        "subnets": args.subnet,
        "warmups": args.warmups,
        "runs": args.runs,
        "results": {},
        "note": "Repeated input lines are benchmark fixtures, not a representative network dataset.",
    }

    with tempfile.TemporaryDirectory(prefix="log_analyzer_n02_") as tmp:
        fixture = Path(tmp) / "benchmark_zeek_conn.log"
        create_fixed_size_log(args.input, fixture, args.records)
        for mode in modes:
            for _ in range(args.warmups):
                run_mode(mode, fixture, args.subnet, args.model_dir, args.records)
            timed = []
            last_details = None
            for _ in range(args.runs):
                last_details = run_mode(mode, fixture, args.subnet, args.model_dir, args.records)
                timed.append(last_details["seconds"])
            report["results"][mode] = summarize(timed, args.seconds_limit)
            report["results"][mode]["last_run_details"] = {
                k: v for k, v in last_details.items() if k != "seconds"
            }
            print(
                f"{mode:8} median={report['results'][mode]['median_seconds']:.4f}s "
                f"max={report['results'][mode]['max_seconds']:.4f}s "
                f"all_runs_pass={report['results'][mode]['all_runs_within_limit']}"
            )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("Saved:", args.output)


if __name__ == "__main__":
    main()
