"""Optional baseline model trainer for the bundled illustrative datasets.

    python src/train_model.py                  # URL model from data/demo_urls.csv
    python src/train_model.py --kind email     # email model from data/demo_emails.csv
    python src/train_model.py --data my.csv --text-col url --label-col label

The bundled demo files are tiny and only exercise the training pipeline. Replace
them with properly licensed, representative labelled data before evaluating a
model, and report held-out precision, recall and F1 rather than accuracy alone.
Models are saved with joblib; only load model files you created or trust.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DEFAULTS = {
    "url": {"data": ROOT / "data" / "demo_urls.csv", "text_col": "url"},
    "email": {"data": ROOT / "data" / "demo_emails.csv", "text_col": "text"},
}


def load_dataset(path: Path, text_col: str, label_col: str = "label") -> tuple[pd.Series, pd.Series]:
    """Return (texts, labels) with label 1 = phishing. Raises ValueError on bad data."""
    df = pd.read_csv(path, encoding="utf-8-sig")
    missing = [c for c in (text_col, label_col) if c not in df.columns]
    if missing:
        raise ValueError(f"missing column(s) {missing}; found {list(df.columns)}")
    df = df.dropna(subset=[text_col, label_col])
    if not set(df[label_col].astype(str)) <= {"0", "1"}:
        raise ValueError("labels must be 0 or 1")
    texts, labels = df[text_col].astype(str), df[label_col].astype(int)
    if labels.nunique() < 2:
        raise ValueError("need both classes (0 and 1) to train")
    if labels.value_counts().min() < 2:
        raise ValueError("need at least 2 rows per class for a stratified split")
    return texts, labels


def build_pipeline() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=1)),
        ("classifier", RandomForestClassifier(n_estimators=150, random_state=42, class_weight="balanced")),
    ])


def train(data: Path, text_col: str, out_path: Path, label_col: str = "label",
          test_size: float = 0.33, seed: int = 42) -> dict:
    """Train on a stratified split, save the model, and return held-out metrics."""
    texts, labels = load_dataset(data, text_col, label_col)
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=test_size, random_state=seed, stratify=labels
    )
    model = build_pipeline().fit(X_train, y_train)
    pred = model.predict(X_test)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, pred, average="binary", pos_label=1, zero_division=0
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out_path)
    return {
        "train_rows": len(X_train),
        "test_rows": len(X_test),
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "model_path": str(out_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train a baseline phishing text classifier (demo).")
    parser.add_argument("--kind", choices=sorted(DEFAULTS), default="url")
    parser.add_argument("--data", type=Path, help="labelled CSV (default: the bundled demo file)")
    parser.add_argument("--text-col", help="text column (default: url or text, by kind)")
    parser.add_argument("--label-col", default="label")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "models")
    args = parser.parse_args(argv)

    data = args.data or DEFAULTS[args.kind]["data"]
    text_col = args.text_col or DEFAULTS[args.kind]["text_col"]
    try:
        result = train(data, text_col, args.out_dir / f"{args.kind}_model.joblib", args.label_col)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"{args.kind} model: {result['train_rows']} train / {result['test_rows']} held-out rows")
    for key in ("accuracy", "precision", "recall", "f1"):
        print(f"  {key:<9} {result[key]:.2%}")
    print(f"Saved model to {result['model_path']}")
    if result["train_rows"] + result["test_rows"] < 200:
        print("Reminder: this dataset is tiny, so these metrics are not meaningful evidence of real-world performance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
