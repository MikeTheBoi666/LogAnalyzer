"""Compare v1 and v2 Isolation Forest models on exactly the same held-out Zeek log.

Uses temporary directories to map versioned model files to the filenames
expected by the existing Analysis Service. Does not modify production models.
"""

from __future__ import annotations

import argparse
from functools import partial
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from typing import Callable


PROFILES = {
    "host-outbound": "host_outbound_iforest",
    "network": "network_iforest",
}


def summarize(result: dict) -> dict:
    if result.get("status") != "completed":
        raise ValueError(f"Analysis failed: {result.get('status')}")
    stats = result["ml_statistics"]
    by_profile = {}
    for key in PROFILES:
        info = stats[key]
        windows = info["analyzed_windows"]
        count = info["alerts"]
        by_profile[key] = {
            "input_windows": info["input_windows"],
            "analyzed_windows": windows,
            "skipped_windows": info["skipped_windows"],
            "alerts": count,
            "flagged_ratio": round(count / windows, 4) if windows else None,
        }
    return {
        "summary": result["summary"],
        "by_profile": by_profile,
    }


def compare_versions(
    input_log: Path,
    subnets: list[str],
    models_dir: Path,
    output: Path,
    analyze_fn: Callable | None = None,
) -> dict:
    if not input_log.is_file():
        raise FileNotFoundError(f"Dataset not found: {input_log}")
    if analyze_fn is None:
        from backend.app.analysis.analysis_service import analyze_network_log
        analyze_fn = partial(analyze_network_log, ml_mode="v1", enable_br004=False)
    version_results = {}

    for version in ("v1", "v2"):
        with TemporaryDirectory(prefix=f"la_compare_{version}_") as tmp:
            scratch = Path(tmp)
            for name in PROFILES.values():
                source_name = f"{name}.joblib" if version == "v1" else f"{name}_v2.joblib"
                source = models_dir / source_name
                if not source.is_file():
                    raise FileNotFoundError(f"Missing {version} model: {source}")
                destination = scratch / f"{name}.joblib"
                shutil.copy2(source, destination)
            result = analyze_fn(file_path=input_log, local_subnets=subnets, model_dir=scratch)
            version_results[version] = summarize(result)

    report = {
        "purpose": "Same holdout, v1-v2 comparison; not an attack-ground-truth evaluation",
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": str(input_log),
        "subnets": subnets,
        "versions": version_results,
        "interpretation": "Compare flagged ratios only. No FPR/precision/recall without labels. Do not select thresholds on the final test set.",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for profile in PROFILES:
        print(f"\n[{profile}]")
        for version in ("v1", "v2"):
            p = version_results[version]["by_profile"][profile]
            print(f" {version}: {p['alerts']}/{p['analyzed_windows']} flagged (ratio={p['flagged_ratio']})")
    print("\nReport:", output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--subnet", action="append", required=True, help="Repeat for more than one subnet")
    parser.add_argument("--model-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    compare_versions(args.input, args.subnet, args.model_dir, args.output)


if __name__ == "__main__":
    main()
