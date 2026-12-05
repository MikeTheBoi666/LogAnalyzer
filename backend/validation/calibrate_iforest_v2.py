"""Experimental calibration of pre-trained Isolation Forest v2 models.

Does NOT train or replace model bundles and does NOT change FastAPI.
From the repository root:

python -m backend.validation.calibrate_iforest_v2 calibrate \
  --input sample_logs/new_sessions/home_02/conn.log \
  --subnet 192.168.1.0/24 \
  --model-dir backend/models \
  --percentile 99 \
  --output validation_results/iforest_v2_calibration.json

python -m backend.validation.calibrate_iforest_v2 evaluate \
  --input sample_logs/new_sessions/otherHome_04/conn.log \
  --subnet 192.168.0.0/24 \
  --model-dir backend/models \
  --config validation_results/iforest_v2_calibration.json \
  --output validation_results/iforest_v2_otherhome_evaluation.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
from typing import Any, Callable

FEATURE_NAMES = (
    "connection_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "max_unique_ports_single_dst_ip",
)
MODEL_FILENAMES = {
    "host-outbound": "host_outbound_iforest_v2.joblib",
    "network": "network_iforest_v2.joblib",
}


def percentile_linear(values: list[float], percentile: float) -> float:
    """Linear interpolation at zero-based rank (n-1)*percentile/100."""
    if not values:
        raise ValueError("Cannot compute percentile on an empty set of scores")
    if not 0 <= percentile <= 100:
        raise ValueError("Percentile must be between 0 and 100")
    if any(not math.isfinite(float(x)) for x in values):
        raise ValueError("Scores must all be finite")
    ordered = sorted(float(x) for x in values)
    position = (len(ordered) - 1) * percentile / 100
    lo = math.floor(position)
    hi = math.ceil(position)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (position - lo)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def eligible_window(window: dict[str, Any]) -> bool:
    """Follow the same four-feature and observed-destination-port rules as v2 training."""
    count = window.get("connection_count")
    observed = window.get("dst_port_observed_count")
    return (
        all(type(window.get(name)) is int and window[name] >= 0 for name in FEATURE_NAMES)
        and type(observed) is int
        and observed == count
    )


def get_estimator(bundle: Any):
    """Discover the fitted estimator in the current serialized bundle.

    This is the only integration assumption that may require adjustment for a
    different isolation_forest.py implementation. No training occurs here.
    """
    if hasattr(bundle, "decision_function"):
        return bundle
    if not isinstance(bundle, dict):
        raise TypeError("load_model returned neither an estimator nor a bundle dict")
    for key in ("model", "estimator", "isolation_forest", "classifier", "iforest"):
        candidate = bundle.get(key)
        if callable(getattr(candidate, "decision_function", None)):
            return candidate
    raise ValueError(
        "No estimator with decision_function() found in model bundle. "
        f"Available bundle keys: {sorted(map(str, bundle.keys()))}. "
        "Check isolation_forest.py to identify the estimator key."
    )


def score_windows(windows: list[dict], bundle: Any) -> dict:
    """Calculate signed anomaly score for ALL eligible windows.

    Positive anomaly_score == negative sklearn decision_function. Original
    detector normally emits an ML alert only if anomaly_score > 0.
    """
    if isinstance(bundle, dict):
        names = bundle.get("feature_names") or bundle.get("features")
        if names is not None and tuple(names) != FEATURE_NAMES:
            raise ValueError(f"Model feature order differs: {tuple(names)!r}")
    model = get_estimator(bundle)
    valid = [w for w in windows if eligible_window(w)]
    if not valid:
        return {"scores": [], "skipped_windows": len(windows)}
    vectors = [[float(w[name]) for name in FEATURE_NAMES] for w in valid]
    decisions = model.decision_function(vectors)
    if len(decisions) != len(valid):
        raise ValueError("Model returned an inconsistent number of scores")
    scored = []
    for window, value in zip(valid, decisions):
        decision = float(value)
        if not math.isfinite(decision):
            raise ValueError("Non-finite model decision score")
        anomaly = -decision
        scored.append({
            "analysis_scope": window.get("analysis_scope"),
            "host_ip": window.get("host_ip"),
            "traffic_direction": window.get("traffic_direction"),
            "window_start": window.get("window_start"),
            "window_end": window.get("window_end"),
            "anomaly_score": anomaly,
            "raw_anomaly": anomaly > 0.0,
            "features_used": {name: window[name] for name in FEATURE_NAMES},
        })
    return {"scores": scored, "skipped_windows": len(windows) - len(valid)}


def load_session_windows(
    input_path: Path,
    subnets: list[str],
    parse_fn: Callable | None = None,
    extract_fn: Callable | None = None,
) -> tuple[dict[str, list[dict]], dict]:
    """Extract each profile from one session, without joining different captures."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input Zeek log not found: {input_path}")
    if not subnets:
        raise ValueError("Specify at least one --subnet in CIDR format")
    if parse_fn is None:
        from backend.app.analysis.parsers.connection_parser import parse_connection_log
        parse_fn = parse_connection_log
    if extract_fn is None:
        from backend.app.analysis.features.network_features import extract_network_and_host_features
        extract_fn = extract_network_and_host_features
    events, invalid = parse_fn(input_path)
    if not events:
        raise ValueError("No valid Zeek events")
    network, hosts = extract_fn(events, local_subnets=subnets, window_seconds=60)
    windows = {
        "host-outbound": [w for w in hosts if w.get("analysis_scope") == "host" and w.get("traffic_direction") == "outbound"],
        "network": [w for w in network if w.get("analysis_scope") == "network"],
    }
    if not windows["network"]:
        raise ValueError("No network windows match the supplied subnets")
    return windows, {
        "valid_events": len(events),
        "invalid_rows": len(invalid),
        "host_outbound_windows": len(windows["host-outbound"]),
        "network_windows": len(windows["network"]),
    }


def score_profiles(windows: dict, model_dir: Path, loader: Callable | None = None) -> tuple[dict, dict]:
    if loader is None:
        from backend.app.analysis.detection.isolation_forest import load_model
        loader = load_model
    scores_by_profile = {}
    model_hashes = {}
    for profile, filename in MODEL_FILENAMES.items():
        path = model_dir / filename
        if not path.is_file():
            raise FileNotFoundError(f"Required v2 model not found: {path}")
        bundle = loader(path)
        if isinstance(bundle, dict):
            scope = bundle.get("analysis_scope")
            if scope is not None and scope != profile:
                raise ValueError(f"Wrong analysis_scope in {path}: {scope!r}, expected {profile}")
        scores_by_profile[profile] = score_windows(windows[profile], bundle)
        model_hashes[profile] = sha256_file(path)
    return scores_by_profile, model_hashes


def calibrate_scores(scores: list[dict], percentile: float, non_decreasing: bool = True) -> dict:
    """Experimental unsupervised calibration; never uses attack labels.

    With non_decreasing=True, the threshold cannot be below the sklearn default
    (zero): the calibration never increases alert volume by construction.
    """
    if len(scores) < 30:
        raise ValueError("At least 30 eligible calibration windows required per profile")
    raw_threshold = percentile_linear([row["anomaly_score"] for row in scores], percentile)
    operational_threshold = max(0.0, raw_threshold) if non_decreasing else raw_threshold
    return {
        "percentile": percentile,
        "raw_percentile_threshold": raw_threshold,
        "threshold": operational_threshold,
        "windows": len(scores),
        "raw_alerts": sum(row["anomaly_score"] > 0.0 for row in scores),
        "calibrated_alerts": sum(row["anomaly_score"] > operational_threshold for row in scores),
        "small_sample_warning": len(scores) < 100,
    }


def summarize_evaluation(rows: list[dict], threshold: float) -> dict:
    return {
        "eligible_windows": len(rows),
        "raw_alerts": sum(row["anomaly_score"] > 0.0 for row in rows),
        "calibrated_alerts": sum(row["anomaly_score"] > threshold for row in rows),
        "raw_rate": sum(row["anomaly_score"] > 0.0 for row in rows) / len(rows) if rows else None,
        "calibrated_rate": sum(row["anomaly_score"] > threshold for row in rows) / len(rows) if rows else None,
        "threshold": threshold,
    }


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def create_calibration(args) -> dict:
    windows, stats = load_session_windows(args.input, args.subnet)
    by_profile, hashes = score_profiles(windows, args.model_dir)
    thresholds = {}
    for profile, scored in by_profile.items():
        thresholds[profile] = calibrate_scores(scored["scores"], args.percentile)
        print(f"[{profile}] raw={thresholds[profile]['raw_alerts']} calibrated={thresholds[profile]['calibrated_alerts']} "
              f"windows={thresholds[profile]['windows']} threshold={thresholds[profile]['threshold']:.6f}")
    report = {
        "schema_version": 1,
        "purpose": "experimental Isolation Forest v2 score calibration; NOT deployed",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "calibration_source": str(args.input),
        "calibration_sha256": sha256_file(args.input),
        "subnets": args.subnet,
        "training_models_sha256": hashes,
        "feature_order": list(FEATURE_NAMES),
        "scores_definition": "anomaly_score = -decision_function(features)",
        "threshold_rule": "alert if anomaly_score > threshold; threshold >= 0",
        "dataset_summary": stats,
        "thresholds": thresholds,
        "limitations": [
            "The calibration dataset is assumed predominantly benign, not individually verified.",
            "Percentiles on 32 network windows are statistically unstable.",
            "No attack-detection guarantee; test recall on independent labeled data.",
        ],
    }
    write_json(args.output, report)
    if args.scores_out:
        write_json(args.scores_out, {"by_profile": by_profile, "source": str(args.input)})
    print("Calibration saved:", args.output)
    return report


def _evaluate_labels(by_profile: dict, thresholds: dict, labels_path: Path, host: str | None) -> dict:
    from backend.validation.metrics import load_labels, confusion_metrics, utc_window
    labels = load_labels(labels_path)
    expected = set(labels)
    reports = {}
    for profile, scored in by_profile.items():
        rows = scored["scores"]
        if profile == "host-outbound":
            if not host:
                raise ValueError("--host required for labeled host-outbound evaluation")
            rows = [r for r in rows if r.get("host_ip") == host]
        if not rows:
            raise ValueError(f"No eligible windows for labeled profile {profile}")
        observed = {utc_window(r["window_start"]) for r in rows}
        if observed != expected:
            raise ValueError(f"Label/window mismatch for {profile}: missing={len(expected-observed)}, extra={len(observed-expected)}")
        scores = {utc_window(r["window_start"]): r["anomaly_score"] for r in rows}
        cutoff = thresholds[profile]["threshold"]
        reports[profile] = {
            "raw": confusion_metrics(labels, {k for k, s in scores.items() if s > 0.0}),
            "calibrated": confusion_metrics(labels, {k for k, s in scores.items() if s > cutoff}),
        }
    return reports


def evaluate_calibration(args) -> dict:
    if not args.config.is_file():
        raise FileNotFoundError(f"Calibration JSON not found: {args.config}")
    calibration = json.loads(args.config.read_text(encoding="utf-8"))
    if calibration.get("schema_version") != 1 or tuple(calibration.get("feature_order", [])) != FEATURE_NAMES:
        raise ValueError("Unsupported calibration configuration")
    windows, stats = load_session_windows(args.input, args.subnet)
    by_profile, hashes = score_profiles(windows, args.model_dir)
    if hashes != calibration["training_models_sha256"]:
        raise ValueError("Model files changed after calibration: hashes do not match")
    evaluation = {}
    for profile, scored in by_profile.items():
        threshold = float(calibration["thresholds"][profile]["threshold"])
        evaluation[profile] = summarize_evaluation(scored["scores"], threshold)
        evaluation[profile]["skipped_windows"] = scored["skipped_windows"]
        print(f"[{profile}] raw={evaluation[profile]['raw_alerts']}/{evaluation[profile]['eligible_windows']} "
              f"calibrated={evaluation[profile]['calibrated_alerts']}/{evaluation[profile]['eligible_windows']} "
              f"threshold={threshold:.6f}")
    report = {
        "purpose": "Independent-model-calibration evaluation; no retraining",
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": str(args.input),
        "dataset_sha256": sha256_file(args.input),
        "subnets": args.subnet,
        "calibration_config": str(args.config),
        "dataset_summary": stats,
        "by_profile": evaluation,
        "interpretation": "Rates are flagged-window ratios, not FPR without labels. Do not select thresholds on this evaluated dataset.",
    }
    if args.labels:
        report["labeled_metrics"] = _evaluate_labels(by_profile, calibration["thresholds"], args.labels, args.host)
        for profile, metrics in report["labeled_metrics"].items():
            original = metrics["raw"]
            calibrated = metrics["calibrated"]
            print(f"  {profile} labeled recall: raw={original['recall']} calibrated={calibrated['recall']}; "
                  f"FPR: raw={original['false_positive_rate']} calibrated={calibrated['false_positive_rate']}")
    write_json(args.output, report)
    if args.scores_out:
        write_json(args.scores_out, {"by_profile": by_profile, "source": str(args.input)})
    print("Evaluation saved:", args.output)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("calibrate", "evaluate"):
        subp = sub.add_parser(name)
        subp.add_argument("--input", type=Path, required=True)
        subp.add_argument("--subnet", action="append", required=True)
        subp.add_argument("--model-dir", type=Path, default=Path("backend/models"))
        subp.add_argument("--output", type=Path, required=True)
        subp.add_argument("--scores-out", type=Path, default=None, help="Optional detailed scores JSON; keep local")
        if name == "calibrate":
            subp.add_argument("--percentile", type=float, default=99.0)
        else:
            subp.add_argument("--config", type=Path, required=True)
            subp.add_argument("--labels", type=Path, default=None, help="Optional labeled synthetic dataset")
            subp.add_argument("--host", default=None, help="Required with --labels; source host in labeled data")
    args = parser.parse_args()
    if args.command == "calibrate":
        create_calibration(args)
    else:
        evaluate_calibration(args)


if __name__ == "__main__":
    main()
