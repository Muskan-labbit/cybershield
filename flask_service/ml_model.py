"""
ml_model.py
-----------
TF-IDF + Logistic Regression text classification pipeline for CyberShield.

HONESTY GUARANTEE:
This module NEVER fabricates predictions or claims to be trained without BOTH:
1. A serialized scikit-learn Pipeline artifact saved via `train.py`
2. A real evaluation report JSON generated from a held-out test split of a real dataset.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = Path(os.environ.get("MODEL_PATH", BASE_DIR / "models" / "scam_classifier.joblib"))
DEFAULT_EVAL_PATH = Path(os.environ.get("EVAL_REPORT_PATH", BASE_DIR / "models" / "evaluation_report.json"))


def _normalize_label(raw: Any) -> int | None:
    """Normalize common binary dataset labels to 1 (scam/spam/phishing) or 0 (legitimate/ham)."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)) and raw in (0, 1):
        return int(raw)
    if isinstance(raw, str):
        token = raw.strip().lower()
        if token in {"1", "scam", "spam", "phishing", "fraud", "malicious", "smishing"}:
            return 1
        if token in {"0", "ham", "legitimate", "legit", "benign", "safe", "normal"}:
            return 0
    return None


def train_and_evaluate(
    dataset_path: str | Path,
    text_column: str = "text",
    label_column: str = "label",
    model_output_path: Path = DEFAULT_MODEL_PATH,
    eval_output_path: Path = DEFAULT_EVAL_PATH,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    """
    Train a real TF-IDF + Logistic Regression model on a labeled CSV dataset,
    evaluate on a stratified held-out test split, and save the model + report.
    """
    import joblib
    import pandas as pd
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        accuracy_score,
        classification_report,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import Pipeline

    csv_path = Path(dataset_path).resolve()
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {csv_path}")

    df = pd.read_csv(csv_path)
    if text_column not in df.columns or label_column not in df.columns:
        raise ValueError(
            f"CSV must contain '{label_column}' and '{text_column}' columns. "
            f"Found columns: {list(df.columns)}"
        )

    cleaned = df[[label_column, text_column]].dropna().copy()
    cleaned["y"] = cleaned[label_column].apply(_normalize_label)
    cleaned["x"] = cleaned[text_column].astype(str).str.strip()
    cleaned = cleaned.dropna(subset=["y"])
    cleaned = cleaned[cleaned["x"].str.len() > 0].drop_duplicates(subset=["x"])
    cleaned["y"] = cleaned["y"].astype(int)

    if len(cleaned) < 20:
        raise ValueError(
            f"Dataset is too small after cleaning ({len(cleaned)} unique rows). "
            "Provide a real labeled dataset with at least 20 unique examples across both classes."
        )

    class_counts = cleaned["y"].value_counts().to_dict()
    if len(class_counts) < 2 or min(class_counts.values()) < 5:
        raise ValueError(
            "Dataset must contain both legitimate (0) and scam/spam (1) classes "
            f"with at least 5 examples each. Found class counts: {class_counts}"
        )

    X_train, X_test, y_train, y_test = train_test_split(
        cleaned["x"].tolist(),
        cleaned["y"].tolist(),
        test_size=test_size,
        random_state=random_state,
        stratify=cleaned["y"].tolist(),
    )

    pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    min_df=2,
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    solver="lbfgs",
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)[:, 1]

    report: dict[str, Any] = {
        "model_name": "tfidf-logistic-regression",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_file": csv_path.name,
        "total_samples_cleaned": int(len(cleaned)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_distribution": {
            "legitimate_0": int(class_counts.get(0, 0)),
            "scam_1": int(class_counts.get(1, 0)),
        },
        "metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_proba)), 4),
        },
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "classification_report": classification_report(
            y_test,
            y_pred,
            target_names=["legitimate", "scam"],
            output_dict=True,
            zero_division=0,
        ),
    }

    model_output_path.parent.mkdir(parents=True, exist_ok=True)
    eval_output_path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(pipeline, model_output_path)
    eval_output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report


class ScamClassifierService:
    """Loads a trained TF-IDF + Logistic Regression pipeline strictly when verified artifacts exist."""

    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        eval_report_path: Path = DEFAULT_EVAL_PATH,
    ) -> None:
        self.model_path = Path(model_path)
        self.eval_report_path = Path(eval_report_path)
        self.pipeline: Any = None
        self.evaluation_report: dict[str, Any] | None = None
        self.load_error: str | None = None
        self._load_if_available()

    def _load_if_available(self) -> None:
        if not self.model_path.exists() or not self.eval_report_path.exists():
            self.pipeline = None
            self.evaluation_report = None
            self.load_error = (
                "No trained model and evaluation report found. "
                "Run `python train.py --data <dataset.csv>` with a real labeled dataset first."
            )
            return

        try:
            import joblib

            report = json.loads(self.eval_report_path.read_text(encoding="utf-8"))
            metrics = report.get("metrics") or {}
            test_samples = int(report.get("test_samples") or 0)
            if test_samples <= 0 or "f1_score" not in metrics:
                raise ValueError("Evaluation report is incomplete or missing test metrics.")

            self.pipeline = joblib.load(self.model_path)
            self.evaluation_report = report
            self.load_error = None
        except Exception as exc:  # pragma: no cover - defensive loader
            self.pipeline = None
            self.evaluation_report = None
            self.load_error = f"Failed to load trained model artifact: {exc}"

    @property
    def is_trained(self) -> bool:
        return self.pipeline is not None and self.evaluation_report is not None

    @property
    def model_name(self) -> str | None:
        if not self.is_trained or not self.evaluation_report:
            return None
        return str(self.evaluation_report.get("model_name", "tfidf-logistic-regression"))

    def status_summary(self) -> dict[str, Any]:
        if not self.is_trained or not self.evaluation_report:
            return {
                "model_trained": False,
                "model_name": None,
                "status": "untrained",
                "message": self.load_error,
                "evaluation_metrics": None,
            }

        return {
            "model_trained": True,
            "model_name": self.model_name,
            "status": "ready",
            "trained_at": self.evaluation_report.get("trained_at"),
            "dataset_file": self.evaluation_report.get("dataset_file"),
            "test_samples": self.evaluation_report.get("test_samples"),
            "evaluation_metrics": self.evaluation_report.get("metrics"),
        }

    def predict(self, text: str) -> dict[str, Any]:
        """
        Run inference using the loaded scikit-learn model.
        If untrained, explicitly returns `status: 'untrained'` with `confidence: None`
        so callers never mistake rule matches for ML predictions.
        """
        if not self.is_trained:
            return {
                "available": False,
                "status": "untrained",
                "model_name": None,
                "prediction": None,
                "outcome": None,
                "confidence": None,
                "scam_probability": None,
                "message": (
                    "ML model is not trained yet. Train it on a real labeled dataset "
                    "using train.py before requesting ML classification confidence."
                ),
            }

        proba = self.pipeline.predict_proba([text])[0]
        scam_prob = float(proba[1])
        legit_prob = float(proba[0])

        if scam_prob >= 0.70:
            outcome = "Potential Scam"
            predicted_label = "scam"
            confidence = round(scam_prob * 100, 2)
        elif scam_prob >= 0.40:
            outcome = "Suspicious"
            predicted_label = "uncertain"
            confidence = round(max(scam_prob, legit_prob) * 100, 2)
        else:
            outcome = "Likely Legitimate"
            predicted_label = "legitimate"
            confidence = round(legit_prob * 100, 2)

        return {
            "available": True,
            "status": "predicted",
            "model_name": self.model_name,
            "prediction": predicted_label,
            "outcome": outcome,
            "confidence": confidence,
            "scam_probability": round(scam_prob, 4),
            "legitimate_probability": round(legit_prob, 4),
            "confidence_note": (
                "Model confidence is the Logistic Regression predicted class probability (0–100%). "
                "It is distinct from DREAD risk severity."
            ),
        }
