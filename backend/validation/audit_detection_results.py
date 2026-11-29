"""Audit host/network alert rates from an exported Log Analyzer result.

Use this only as a diagnostic. Without ground-truth labels, 'flagged_rate'
means share of analyzed windows reported anomalous, NOT false-positive rate.

Example:
  python -m backend.validation.audit_detection_results \
    --input validation_results/real_predictions.json \
    --output validation_results/real_audit.json
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
from typing import Any

PROFILES = {
    "host-outbound": ("host", "outbound"),
    "network": ("network", "both"),
}


def _number(value: Any) -> bool:
    return type(value) in (int, float) and not isinstance(value, bool)


def _event_key(event: dict) -> tuple:
    return (
        event.get("analysis_scope"),
        event.get("host_ip"),
        event.get("traffic_direction"),
        event.get("window_start"),
        event.get("window_end"),
    )


def audit_results(result: dict) -> dict:
    """Return count-based, non-classification diagnostics for each ML profile.

    Raise for malformed input instead of silently treating unknown data as
    negative. Counts are distinct host+direction+window units, not timestamps.
    """
    if not isinstance(result, dict):
        raise TypeError("result must be an object")
    stats = result.get("ml_statistics")
    events = result.get("alerts")
    if not isinstance(stats, dict) or not isinstance(events, list):
        raise ValueError("Expected 'ml_statistics' object and 'alerts' array")

    windows: dict[str, set[tuple]] = {p: set() for p in PROFILES}
    hosts: dict[str, dict[str, set[tuple]]] = {
        p: defaultdict(set) for p in PROFILES
    }
    agreements: dict[str, set[tuple]] = {p: set() for p in PROFILES}
    anomaly_scores: dict[str, list[float]] = {p: [] for p in PROFILES}
    model_versions: dict[str, set[str]] = {p: set() for p in PROFILES}

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Hybrid alerts must be JSON objects")
        evidence = event.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise ValueError("Each hybrid alert requires nonempty 'evidence'")
        key = _event_key(event)
        methods = {
            item.get("detection_method")
            for item in evidence
            if isinstance(item, dict)
        }
        if "isolation_forest" not in methods:
            continue
        for profile, (scope, direction) in PROFILES.items():
            if event.get("analysis_scope") != scope or event.get("traffic_direction") != direction:
                continue
            windows[profile].add(key)
            if "behavioral_rule" in methods:
                agreements[profile].add(key)
            host = event.get("host_ip") if scope == "host" else "_aggregate_network_"
            hosts[profile][str(host)].add(key)
            for item in evidence:
                if not isinstance(item, dict) or item.get("detection_method") != "isolation_forest":
                    continue
                score = item.get("anomaly_score")
                if _number(score):
                    anomaly_scores[profile].append(float(score))
                if item.get("model_version"):
                    model_versions[profile].add(str(item["model_version"]))

    report = {
        "purpose": "ML alert-rate diagnostic (not a performance or false-positive metric)",
        "profiles": {},
        "warnings": [
            "Flagged rates are not false-positive rates without independently verified benign labels.",
            "Score statistics include only emitted ML alerts, not normal/unflagged windows.",
            "Training-data alert rates must not be reported as held-out evaluation.",
            "Host-window counts may include multiple distinct host identities in the same minute.",
        ],
    }
    for profile in PROFILES:
        s = stats.get(profile)
        if not isinstance(s, dict):
            raise ValueError(f"Missing model statistics for {profile}")
        analyzed = s.get("analyzed_windows")
        if type(analyzed) is not int or analyzed < 0:
            raise ValueError(f"Invalid analyzed_windows for {profile}")
        counted = len(windows[profile])
        if counted > analyzed:
            raise ValueError(f"Found {counted} flagged units but only {analyzed} analyzed for {profile}")
        scores = anomaly_scores[profile]
        report["profiles"][profile] = {
            "analyzed_windows": analyzed,
            "flagged_windows": counted,
            "flagged_rate": round(counted / analyzed, 6) if analyzed else None,
            "corroborated_by_behavioral_rule": len(agreements[profile]),
            "flagged_windows_by_host": {
                host: len(keys) for host, keys in sorted(hosts[profile].items())
            },
            "alert_score_min": min(scores) if scores else None,
            "alert_score_max": max(scores) if scores else None,
            "model_versions": sorted(model_versions[profile]),
        }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.input.is_file():
        parser.error(f"Missing input file: {args.input}")
    result = json.loads(args.input.read_text(encoding="utf-8"))
    report = audit_results(result)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for profile, data in report["profiles"].items():
        rate = f'{100 * data["flagged_rate"]:.1f}%' if data["flagged_rate"] is not None else "N/A"
        print(f'[{profile}] flagged={data["flagged_windows"]}/{data["analyzed_windows"]} rate={rate} '
              f'corroborated={data["corroborated_by_behavioral_rule"]}')
        print(f'  by_host: {data["flagged_windows_by_host"]}')
    print(f'Saved: {args.output}')


if __name__ == "__main__":
    main()
