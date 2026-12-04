"""Train separate host-outbound and network Isolation Forest v2 models.

Reads independent Zeek sessions, extracts features within each session, and
concatenates ONLY the resulting feature windows. Training/calibration/test roles
are enforced so that holdout datasets are never included in model fitting.

Run from the root of the Log Analyzer repository:
 python -m backend.training.train_multisession --manifest backend/training/dataset_manifest_v2.json --dry-run
 python -m backend.training.train_multisession --manifest backend/training/dataset_manifest_v2.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Any, Callable

FEATURE_NAMES = (
    "connection_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "max_unique_ports_single_dst_ip",
)
MIN_WINDOWS = 30
OUTPUT_NAMES = {
    "host-outbound": "host_outbound_iforest_v2.joblib",
    "network": "network_iforest_v2.joblib",
}


def load_manifest(manifest_path: Path, project_root: Path) -> list[dict[str, Any]]:
    """Validate session identities, roles, paths and local CIDR networks."""
    content = json.loads(manifest_path.read_text(encoding="utf-8"))
    sessions = content.get("sessions")
    if not isinstance(sessions, list) or not sessions:
        raise ValueError("Manifest must have a nonempty 'sessions' list")

    names: set[str] = set()
    paths: set[Path] = set()
    validated = []
    for i, session in enumerate(sessions, 1):
        if not isinstance(session, dict):
            raise ValueError(f"Session {i} must be an object")
        name = session.get("id")
        role = session.get("role")
        path_str = session.get("path")
        subnet_strs = session.get("subnets")
        if not isinstance(name, str) or not name.strip() or name in names:
            raise ValueError(f"Session {i} has empty/duplicate id: {name!r}")
        if role not in ("train", "calibration", "test"):
            raise ValueError(f"Invalid role for {name}: {role!r}")
        if not isinstance(path_str, str) or not path_str.strip():
            raise ValueError(f"Missing path for {name}")
        if not isinstance(subnet_strs, list) or not subnet_strs or not all(isinstance(s, str) for s in subnet_strs):
            raise ValueError(f"Missing CIDR subnet list for {name}")
        subnets = [str(ipaddress.ip_network(subnet, strict=False)) for subnet in subnet_strs]
        if not all("/" in subnet for subnet in subnet_strs):
            raise ValueError(f"CIDR prefix is mandatory for {name}")
        path = (project_root / path_str).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Input file not found for {name}: {path}")
        if path in paths:
            raise ValueError(f"Dataset {path} is repeated across roles/sessions")
        names.add(name)
        paths.add(path)
        validated.append({"id": name, "role": role, "path": path, "subnets": subnets})

    if sum(s["role"] == "train" for s in validated) < 2:
        raise ValueError("Require at least two training sessions for multi-session training")
    return validated


def eligible_window(window: dict[str, Any]) -> bool:
    """Match current detector's four integer features and observed-port rule."""
    count = window.get("connection_count")
    observed = window.get("dst_port_observed_count")
    return (
        all(type(window.get(feature)) is int and window[feature] >= 0 for feature in FEATURE_NAMES)
        and type(observed) is int
        and observed == count
    )


def sha256_file(path: Path) -> str:
    """Digest source file to document dataset provenance (no raw logs in report)."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_training_features(
    sessions: list[dict[str, Any]],
    parse_fn: Callable,
    extract_fn: Callable,
) -> tuple[dict[str, list[dict]], list[dict]]:
    """Extract each session independently; concatenate feature rows afterwards."""
    windows: dict[str, list[dict]] = {"host-outbound": [], "network": []}
    session_reports = []

    for s in sessions:
        if s["role"] != "train":
            # Critical: never parse, extract, or fit calibration/test captures.
            session_reports.append({"id": s["id"], "role": s["role"], "used_for_training": False})
            continue

        events, invalid = parse_fn(s["path"])
        if not events:
            raise ValueError(f"No usable events in training session {s['id']}")
        # Training data quality: N04 permits continued parsing, but >5% invalid
        # rows are not silently included in a model build.
        malformed_rate = len(invalid) / (len(events) + len(invalid))
        if malformed_rate > 0.05:
            raise ValueError(f"Training session {s['id']} exceeds 5% malformed rows")

        network, host = extract_fn(events, local_subnets=s["subnets"], window_seconds=60)
        host_outbound = [w for w in host if w.get("analysis_scope") == "host" and w.get("traffic_direction") == "outbound"]
        network_only = [w for w in network if w.get("analysis_scope") == "network"]
        eligible_host = [w for w in host_outbound if eligible_window(w)]
        eligible_network = [w for w in network_only if eligible_window(w)]
        if not eligible_host or not eligible_network:
            raise ValueError(f"No eligible windows for host/network in training session {s['id']}")
        windows["host-outbound"].extend(eligible_host)
        windows["network"].extend(eligible_network)
        session_reports.append({
            "id": s["id"], "role": "train", "used_for_training": True,
            "file": s["path"].name, "sha256": sha256_file(s["path"]),
            "subnets": s["subnets"],
            "valid_events": len(events), "invalid_rows": len(invalid),
            "host_outbound_windows": len(host_outbound),
            "eligible_host_outbound_windows": len(eligible_host),
            "network_windows": len(network_only),
            "eligible_network_windows": len(eligible_network),
        })
    return windows, session_reports


def _skipped_count(skipped: Any) -> int:
    return len(skipped) if hasattr(skipped, "__len__") else int(skipped)


def run_training(
    manifest_path: Path,
    output_dir: Path,
    report_path: Path,
    project_root: Path,
    dry_run: bool = False,
    parse_fn: Callable | None = None,
    extract_fn: Callable | None = None,
    train_fn: Callable | None = None,
    save_fn: Callable | None = None,
) -> dict:
    """Create new v2 files only. Existing v1 model paths are untouched."""
    sessions = load_manifest(manifest_path, project_root)
    if parse_fn is None:
        from backend.app.analysis.parsers.connection_parser import parse_connection_log as parse_fn
    if extract_fn is None:
        from backend.app.analysis.features.network_features import extract_network_and_host_features as extract_fn

    windows, session_reports = collect_training_features(sessions, parse_fn, extract_fn)
    for profile, feature_rows in windows.items():
        if len(feature_rows) < MIN_WINDOWS:
            raise ValueError(f"{profile}: {len(feature_rows)} eligible windows; at least {MIN_WINDOWS} required")

    report = {
        "purpose": "multi-session Isolation Forest v2 training",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_manifest": str(manifest_path),
        "dry_run": dry_run,
        "sessions": session_reports,
        "profiles": {
            name: {"eligible_training_windows": len(rows)}
            for name, rows in windows.items()
        },
        "note": "Held-out calibration/test sessions were not parsed or used for fitting. The v1 model files are unchanged.",
    }

    if not dry_run:
        # Do not train or partially save if an output file already exists.
        destinations = {profile: output_dir / name for profile, name in OUTPUT_NAMES.items()}
        existing = [str(path) for path in destinations.values() if path.exists()]
        if existing:
            raise FileExistsError(f"v2 models already exist; do not overwrite: {existing}")
        if train_fn is None or save_fn is None:
            from backend.app.analysis.detection.isolation_forest import train_isolation_forest, save_model
            train_fn = train_fn or train_isolation_forest
            save_fn = save_fn or save_model

        bundles = {}
        for profile in ("host-outbound", "network"):
            bundle, skipped = train_fn(windows[profile])
            if not isinstance(bundle, dict):
                raise TypeError("Expected train_isolation_forest() to return a model bundle dict")
            bundle["analysis_scope"] = profile
            bundle["training_sessions"] = [s["id"] for s in sessions if s["role"] == "train"]
            bundle["model_version"] = "iforest-connections-v2"
            report["profiles"][profile]["skipped_by_trainer"] = _skipped_count(skipped)
            report["profiles"][profile]["model_file"] = str(destinations[profile])
            bundles[profile] = bundle
        output_dir.mkdir(parents=True, exist_ok=True)
        for profile, bundle in bundles.items():
            save_fn(bundle, destinations[profile])

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for profile, stats in report["profiles"].items():
        print(f"[{profile}] eligible training windows: {stats['eligible_training_windows']}")
        if "model_file" in stats:
            print("  model saved:", stats["model_file"])
    print("Report:", report_path)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("backend/training/dataset_manifest_v2.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--report", type=Path, default=Path("validation_results/training_v2_report.json"))
    parser.add_argument("--dry-run", action="store_true", help="Validate and count windows; do not train or save models")
    args = parser.parse_args()
    run_training(args.manifest, args.output_dir, args.report, Path.cwd(), args.dry_run)


if __name__ == "__main__":
    main()
