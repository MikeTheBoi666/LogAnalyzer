"""Run unified detection and export complete hybrid alerts to JSON.

Input/outputs are local and no HTTP endpoint is required.
Uses the already implemented analyze_network_log service.
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Zeek conn.log JSON Lines")
    parser.add_argument("--subnet", action="append", required=True, help="Local CIDR. Repeat for multiple subnets.")
    parser.add_argument("--model-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--include-logs", action="store_true", help="Include normalized events (larger, potentially sensitive export)")
    args = parser.parse_args()

    # Import late so this helper can be inspected without loading the ML engine.
    from backend.app.analysis.analysis_service import analyze_network_log

    result = analyze_network_log(
        file_path=args.input,
        local_subnets=args.subnet,
        model_dir=args.model_dir,
    )
    if result.get("status") != "completed":
        raise RuntimeError(f"Analysis did not complete: {result.get('status')}")
    if not args.include_logs:
        result.pop("logs", None)
    result["export_metadata"] = {
        "input_filename": args.input.name,
        "subnets": args.subnet,
        "exported_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "includes_logs": args.include_logs,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"summary": result["summary"], "ml_statistics": result["ml_statistics"]}, indent=2))
    print("Saved:", args.output)


if __name__ == "__main__":
    main()
