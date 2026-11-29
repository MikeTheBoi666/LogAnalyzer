"""CLI: evaluate the existing hybrid JSON against labeled UTC windows.

Usage:
    python -m backend.validation.evaluate_labeled_windows \
      --predictions results/synthetic_predictions.json \
      --labels sample_logs/test_conn_labels.json \
      --scope host --host 192.0.2.10 --output results/evaluation_host.json
"""

import argparse
import json
from pathlib import Path

from backend.validation.metrics import load_labels, evaluate_predictions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--scope", choices=("host", "network"), required=True)
    parser.add_argument("--host", help="Required for host scope, e.g. 192.0.2.10")
    parser.add_argument("--direction", choices=("outbound", "inbound"), default="outbound")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    labels = load_labels(args.labels)
    with args.predictions.open(encoding="utf-8") as handle:
        predictions = json.load(handle)
    results = evaluate_predictions(labels, predictions, args.scope, args.host, args.direction)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Labeled windows: {len(labels)}")
    print(f"Scope: {args.scope}" + (f" / {args.host} / {args.direction}" if args.host else ""))
    for name, metrics in results["metrics"].items():
        def fmt(v):
            return "N/A" if v is None else f"{v:.4f}"
        print(
            f"{name:18} TP={metrics['TP']:3} FP={metrics['FP']:3} "
            f"FN={metrics['FN']:3} TN={metrics['TN']:3} "
            f"P={fmt(metrics['precision'])} R={fmt(metrics['recall'])} "
            f"F1={fmt(metrics['f1'])} FPR={fmt(metrics['false_positive_rate'])}"
        )
    for warning in results["warnings"]:
        print("WARNING:", warning)
    print("Saved:", args.output)


if __name__ == "__main__":
    main()
