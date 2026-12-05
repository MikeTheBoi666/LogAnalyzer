"""Misura la disponibilità delle feature candidate prima del training v3."""

import argparse
import json
from math import isfinite
from pathlib import Path
from statistics import median

from backend.app.analysis.features.extended_features import CANDIDATE_FEATURE_NAMES
from backend.app.analysis.features.network_features import extract_network_and_host_features
from backend.app.analysis.parsers.connection_parser import parse_connection_log


def summarize_features(windows):
    """Non sostituisce None con zero e non usa etichette per selezionare le feature."""
    total = len(windows)
    features = {}
    complete = 0
    for window in windows:
        if all(type(window.get(name)) in (int, float) and isfinite(window[name])
               for name in CANDIDATE_FEATURE_NAMES):
            complete += 1
    for name in CANDIDATE_FEATURE_NAMES:
        values = [w[name] for w in windows if type(w.get(name)) in (int, float) and isfinite(w[name])]
        observed = len(values)
        features[name] = {
            "observed": observed, "missing": total - observed,
            "coverage": observed / total if total else None,
            "median": median(values) if values else None,
            "distinct_values": len(set(values)),
        }
    return {"windows": total, "complete_candidate_windows": complete, "features": features}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--subnet", action="append", required=True, help="CIDR; ripetibile")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    events, errors = parse_connection_log(args.input)
    network, hosts = extract_network_and_host_features(events, args.subnet)
    profiles = {
        "network": network,
        "host-outbound": [w for w in hosts if w["traffic_direction"] == "outbound"],
    }
    report = {
        "valid_events": len(events), "invalid_rows": len(errors),
        "window_seconds": 60,
        "note": "Coverage counts finite values, not completeness of underlying field observations or ML eligibility.",
        "profiles": {scope: summarize_features(windows) for scope, windows in profiles.items()},
    }
    for scope, stats in report["profiles"].items():
        print(f"\n[{scope}] windows={stats['windows']} complete={stats['complete_candidate_windows']}")
        for name, row in stats["features"].items():
            print(f"{name:38} {row['observed']}/{stats['windows']} median={row['median']} distinct={row['distinct_values']}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
