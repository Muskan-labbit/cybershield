"""
train.py
--------
Command-line script to train and evaluate CyberShield's TF-IDF + Logistic Regression
classifier on a real labeled CSV dataset.

Example usage:
    python train.py --data data/sms_spam.csv --label-col label --text-col text
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ml_model import DEFAULT_EVAL_PATH, DEFAULT_MODEL_PATH, train_and_evaluate


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Train CyberShield TF-IDF + Logistic Regression classifier on a real CSV dataset."
    )
    parser.add_argument("--data", required=True, help="Path to labeled CSV dataset.")
    parser.add_argument("--label-col", default="label", help="Name of the label column (default: label).")
    parser.add_argument("--text-col", default="text", help="Name of the text column (default: text).")
    parser.add_argument("--test-size", type=float, default=0.2, help="Hold-out test fraction (default: 0.2).")
    parser.add_argument("--model-out", default=str(DEFAULT_MODEL_PATH), help="Output path for .joblib pipeline.")
    parser.add_argument("--report-out", default=str(DEFAULT_EVAL_PATH), help="Output path for evaluation JSON.")
    args = parser.parse_args()

    try:
        report = train_and_evaluate(
            dataset_path=args.data,
            text_column=args.text_col,
            label_column=args.label_col,
            model_output_path=Path(args.model_out),
            eval_output_path=Path(args.report_out),
            test_size=args.test_size,
        )
    except Exception as exc:
        print(f"Training failed: {exc}", file=sys.stderr)
        return 1

    print("Training and evaluation complete.")
    print(json.dumps(report, indent=2))
    print(f"\nSaved model artifact: {args.model_out}")
    print(f"Saved evaluation report: {args.report_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
