"""Window-level detection metrics with explicit evaluation scope.

All predictions and ground-truth labels are matched on UTC window_start.
The current dataset has labels for one monitored host (host-outbound) or
for the corresponding network aggregate. Never mix the two scopes.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
from typing import Any


POSITIVE_LABELS = {"synthetic_anomaly", "anomaly", "malicious", "attack", "1"}
NEGATIVE_LABELS = {"synthetic_normal", "normal", "benign", "0"}


def utc_window(value: str) -> str:
    """Normalize ISO timestamps into identical UTC seconds (reject naive dates)."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid window_start: {value!r}")
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid ISO timestamp: {value!r}") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError(f"window_start must include a timezone: {value!r}")
    if timestamp.microsecond:
        # Windows are aligned to a full second; do not hide mismatches.
        raise ValueError(f"window_start must be second-aligned: {value!r}")
    return timestamp.astimezone(timezone.utc).isoformat(timespec="seconds")


def load_labels(path: str | Path) -> dict[str, bool]:
    """Read windows_detail labels. Never infer unspecified labels as normal."""
    with Path(path).open(encoding="utf-8") as handle:
        document = json.load(handle)
    if not isinstance(document, dict) or not isinstance(document.get("windows_detail"), list):
        raise ValueError("Labels JSON must contain a 'windows_detail' array")

    labels: dict[str, bool] = {}
    for row in document["windows_detail"]:
        if not isinstance(row, dict):
            raise ValueError("Each label row must be an object")
        start = utc_window(row.get("window_start"))
        raw_label = row.get("label")
        label = str(raw_label).strip().lower()
        if label in POSITIVE_LABELS:
            positive = True
        elif label in NEGATIVE_LABELS:
            positive = False
        else:
            raise ValueError(f"Unknown label {raw_label!r} for {start}")
        if start in labels:
            raise ValueError(f"Duplicate ground-truth window: {start}")
        labels[start] = positive
    if not labels:
        raise ValueError("The labels file is empty")
    return labels


def confusion_metrics(labels: dict[str, bool], flagged_windows: set[str]) -> dict[str, Any]:
    """Compute confusion matrix for all explicitly labeled windows."""
    if not labels:
        raise ValueError("At least one labeled window is required")
    flagged = set(flagged_windows)
    tp = sum(labels[key] and key in flagged for key in labels)
    fp = sum(not labels[key] and key in flagged for key in labels)
    fn = sum(labels[key] and key not in flagged for key in labels)
    tn = sum(not labels[key] and key not in flagged for key in labels)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    specificity = tn / (tn + fp) if tn + fp else None
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fpr, "specificity": specificity,
        "accuracy": (tp + tn) / len(labels),
        "labeled_windows": len(labels),
        "positive_windows": tp + fn,
        "negative_windows": tn + fp,
    }


def evaluate_predictions(
    labels: dict[str, bool],
    analysis: dict[str, Any],
    scope: str,
    host: str | None = None,
    direction: str = "outbound",
) -> dict[str, Any]:
    """Evaluate alert-level flags from the unified analysis response.

    "hybrid_union" means any detector flagged that time window.
    "both_detectors" means BOTH behavioral and Isolation Forest flagged it.
    Neither should be interpreted as verified malicious traffic.
    """
    if scope not in {"host", "network"}:
        raise ValueError("scope must be 'host' or 'network'")
    if scope == "host" and not host:
        raise ValueError("--host is required when evaluating host-level labels")
    if scope == "network" and host is not None:
        raise ValueError("--host cannot be used with network-level evaluation")

    alerts = analysis.get("alerts")
    if not isinstance(alerts, list):
        raise ValueError("Analysis JSON must contain an 'alerts' array")

    detected = {
        "behavioral_rule": set(),
        "isolation_forest": set(),
        "hybrid_union": set(),
        "both_detectors": set(),
    }
    off_label = set()

    for event in alerts:
        if not isinstance(event, dict):
            raise ValueError("Each hybrid event must be a JSON object")
        if event.get("analysis_scope") != scope:
            continue
        if scope == "host" and (
            event.get("host_ip") != host
            or event.get("traffic_direction") != direction
        ):
            continue
        if scope == "network" and event.get("traffic_direction") != "both":
            continue

        start = utc_window(event.get("window_start"))
        evidence = event.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise ValueError(f"Hybrid event {start} is missing its evidence")
        methods = {item.get("detection_method") for item in evidence if isinstance(item, dict)}
        if not methods:
            raise ValueError(f"Hybrid event {start} has no known detection methods")
        unknown = methods.difference({"isolation_forest", "behavioral_rule"})
        if unknown:
            raise ValueError(f"Unsupported detection methods in {start}: {unknown}")

        if start not in labels:
            off_label.add(start)
            continue
        detected["hybrid_union"].add(start)
        if "behavioral_rule" in methods:
            detected["behavioral_rule"].add(start)
        if "isolation_forest" in methods:
            detected["isolation_forest"].add(start)
        if {"behavioral_rule", "isolation_forest"} <= methods:
            detected["both_detectors"].add(start)

    result = {
        "scope": scope,
        "host": host,
        "direction": direction if scope == "host" else "both",
        "evaluation_type": "window-level classification on explicitly labeled windows",
        "metrics": {
            method: confusion_metrics(labels, windows)
            for method, windows in detected.items()
        },
        "unmatched_predicted_windows": sorted(off_label),
        "warnings": [],
    }

    ml_profile = "network" if scope == "network" else "host-outbound"
    stats = analysis.get("ml_statistics", {}).get(ml_profile)
    if not isinstance(stats, dict):
        result["warnings"].append(
            f"Missing ml_statistics for {ml_profile}; cannot verify ML window coverage."
        )
    else:
        skipped = stats.get("skipped_windows")
        if isinstance(skipped, int) and skipped > 0:
            result["warnings"].append(
                f"{skipped} ML windows were skipped. The reported ML metrics count "
                "unflagged labeled windows as negative; inspect coverage before publication."
            )
        if skipped is None:
            result["warnings"].append(
                "ML skipped_windows unavailable; inspect inference coverage before publication."
            )

    result["warnings"].append(
        "Synthetic scenario labels are not ground-truth attacks; "
        "these metrics measure agreement with constructed scenarios."
    )
    return result
