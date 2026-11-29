"""Compare Isolation Forest input features between two Zeek conn.log datasets.

Diagnostic only: does NOT fit models, choose thresholds, or modify detectors.
Call from repository root with python -m backend.validation.compare_feature_distributions.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import median

FEATURE_NAMES = (
    "connection_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "max_unique_ports_single_dst_ip",
)


def nearest_rank(values: list[int], proportion: float) -> int | None:
    """Return empirical percentile by nearest-rank convention; None for empty input."""
    if not 0.0 <= proportion <= 1.0:
        raise ValueError("proportion must be between 0 and 1")
    if not values:
        return None
    sorted_values = sorted(values)
    return sorted_values[max(0, math.ceil(len(sorted_values) * proportion) - 1)]


def summarize_windows(windows: list[dict]) -> dict:
    """Summarize only windows with fully observed destination ports and valid ML features."""
    eligible = []
    for window in windows:
        values = [window.get(feature) for feature in FEATURE_NAMES]
        count = window.get("connection_count")
        observed = window.get("dst_port_observed_count")
        if (
            all(type(value) is int and value >= 0 for value in values)
            and type(observed) is int
            and observed == count
        ):
            eligible.append(window)
    features = {}
    for name in FEATURE_NAMES:
        values = [window[name] for window in eligible]
        features[name] = {
            "min": min(values) if values else None,
            "median": median(values) if values else None,
            "p90": nearest_rank(values, 0.9),
            "max": max(values) if values else None,
        }
    return {
        "total_windows": len(windows),
        "eligible_windows": len(eligible),
        "excluded_windows": len(windows) - len(eligible),
        "features": features,
    }


def analyze_log(path: Path, subnets: list[str]) -> dict:
    # Import real project interfaces only when analysis is executed.
    from backend.app.analysis.parsers.connection_parser import parse_connection_log
    from backend.app.analysis.features.network_features import extract_network_and_host_features

    events, malformed = parse_connection_log(path)
    network_windows, host_windows = extract_network_and_host_features(
        events, local_subnets=subnets, window_seconds=60
    )
    outbound = [w for w in host_windows if w.get("traffic_direction") == "outbound"]
    return {
        "path": str(path),
        "subnets": subnets,
        "valid_events": len(events),
        "invalid_rows": len(malformed),
        "host_outbound": summarize_windows(outbound),
        "network": summarize_windows(network_windows),
    }


def compare_medians(baseline: dict, candidate: dict) -> dict:
    """Ratios are descriptive only, not a significance test or tuning guidance."""
    comparison = {}
    for scope in ("host_outbound", "network"):
        comparison[scope] = {}
        for name in FEATURE_NAMES:
            b = baseline[scope]["features"][name]["median"]
            c = candidate[scope]["features"][name]["median"]
            comparison[scope][name] = {
                "baseline_median": b,
                "candidate_median": c,
                "candidate_over_baseline": round(c / b, 4) if b not in (None, 0) and c is not None else None,
            }
    return comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True, help="Zeek conn.log used for training")
    parser.add_argument("--baseline-subnet", action="append", required=True)
    parser.add_argument("--candidate", type=Path, required=True, help="Zeek conn.log used for evaluation")
    parser.add_argument("--candidate-subnet", action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for path in (args.baseline, args.candidate):
        if not path.is_file():
            parser.error(f"Missing input file: {path}")
    baseline = analyze_log(args.baseline, args.baseline_subnet)
    candidate = analyze_log(args.candidate, args.candidate_subnet)
    report = {
        "purpose": "descriptive feature distribution comparison (not attack classification)",
        "baseline": baseline,
        "candidate": candidate,
        "median_comparison": compare_medians(baseline, candidate),
        "limitations": [
            "Host-outbound windows may combine multiple host identities; compare with care.",
            "Quantiles are descriptive; they do not establish causality or calibrate scores.",
            "Only windows with complete destination-port observations are included in feature statistics.",
            "The candidate file must remain a held-out test set; do not tune hyperparameters on its labels.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for scope in ("host_outbound", "network"):
        print(f"\n[{scope}] baseline={baseline[scope]['eligible_windows']} candidate={candidate[scope]['eligible_windows']} eligible windows")
        for feat, stats in report["median_comparison"][scope].items():
            print(f"  {feat:36} baseline p50={stats['baseline_median']!s:>8} candidate p50={stats['candidate_median']!s:>8} ratio={stats['candidate_over_baseline']}")
    print(f"\nSaved: {args.output}")


if __name__ == "__main__":
    main()
