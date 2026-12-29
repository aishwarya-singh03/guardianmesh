"""Optional baseline model trainer for the bundled illustrative datasets.

    python src/train_model.py                  # URL model from data/demo_urls.csv
    python src/train_model.py --kind email     # email model from data/demo_emails.csv
    python src/train_model.py --data my.csv --text-col url --label-col label
    python src/train_model.py --dataset malicious-urls --data data/raw/malicious_phish.csv \\
        --model logreg --max-rows 100000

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
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # lets `python src/train_model.py` import src.data
from src.data import PRESETS, load_labelled, resolve_options  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DEFAULTS = {
    "url": {"data": ROOT / "data" / "demo_urls.csv", "text_col": "url"},
    "email": {"data": ROOT / "data" / "demo_emails.csv", "text_col": "text"},
}


def load_dataset(path: Path, text_col: str, label_col: str = "label", **load_opts):
    """Return (texts, labels, stats) with label 1 = phishing. Raises ValueError on bad data.

    ``load_opts`` are the positive/negative/strict options of ``src.data.load_labelled``.
    """
    rows, stats = load_labelled(path, text_col, label_col, **load_opts)
    texts = pd.Series([t for t, _ in rows], dtype="string").astype(str)
    labels = pd.Series([lab for _, lab in rows], dtype=int)
    if labels.nunique() < 2:
        raise ValueError("need both classes (0 and 1) to train")
    if labels.value_counts().min() < 2:
        raise ValueError("need at least 2 rows per class for a stratified split")
    return texts, labels, stats


def build_pipeline(model: str = "rf") -> Pipeline:
    if model == "logreg":  # light enough for hundreds of thousands of URLs
        return Pipeline([
            ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=2,
                                      max_features=300_000, sublinear_tf=True)),
            ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ])
    if model != "rf":
        raise ValueError("model must be 'rf' or 'logreg'")
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=1)),
        ("classifier", RandomForestClassifier(n_estimators=150, random_state=42, class_weight="balanced")),
    ])


def train(data: Path, text_col: str, out_path: Path, label_col: str = "label",
          test_size: float = 0.33, seed: int = 42, model: str = "rf",
          max_rows: int | None = None, **load_opts) -> dict:
    """Train on a stratified split, save the model, and return held-out metrics."""
    load_opts = load_opts or {"positive": ("1",), "negative": ("0",), "strict": True}
    texts, labels, stats = load_dataset(data, text_col, label_col, **load_opts)
    if max_rows and len(texts) > max_rows:  # stratified subsample keeps the class ratio
        texts, _, labels, _ = train_test_split(texts, labels, train_size=max_rows, random_state=seed, stratify=labels)
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=test_size, random_state=seed, stratify=labels
    )
    pipeline = build_pipeline(model).fit(X_train, y_train)
    pred = pipeline.predict(X_test)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, pred, average="binary", pos_label=1, zero_division=0
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, out_path)
    return {
        "model": model,
        "train_rows": len(X_train),
        "test_rows": len(X_test),
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "model_path": str(out_path),
        "data": stats.as_dict(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train a baseline phishing text classifier (demo).")
    parser.add_argument("--kind", choices=sorted(DEFAULTS), default="url")
    parser.add_argument("--data", type=Path, help="labelled CSV (default: the bundled demo file)")
    parser.add_argument("--text-col", help="text column (default: url or text, by kind)")
    parser.add_argument("--label-col", help="label column (default: label)")
    parser.add_argument("--dataset", choices=sorted(PRESETS), help="preset for a known Kaggle dataset; needs --data")
    parser.add_argument("--positive", help="comma-separated label values that mean phishing, e.g. phishing,malware")
    parser.add_argument("--negative", help="comma-separated label values that mean legitimate, e.g. benign")
    parser.add_argument("--model", choices=["rf", "logreg"], default="rf",
                        help="rf (default, small data) or logreg (large data)")
    parser.add_argument("--max-rows", type=int, help="stratified subsample size before the train/test split")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "models")
    args = parser.parse_args(argv)

    try:
        if args.dataset and not args.data:
            raise ValueError("--dataset needs --data pointing at the downloaded file")
        data = args.data or DEFAULTS[args.kind]["data"]
        opts = resolve_options(args.dataset, args.text_col, args.label_col, args.positive, args.negative,
                               default_text_col=DEFAULTS[args.kind]["text_col"])
        text_col, label_col = opts.pop("text_col"), opts.pop("label_col")
        result = train(data, text_col, args.out_dir / f"{args.kind}_model.joblib", label_col,
                       model=args.model, max_rows=args.max_rows, **opts)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    d = result["data"]
    print(f"{args.kind} model ({result['model']}): {result['train_rows']:,} train / {result['test_rows']:,} held-out rows")
    print(f"  data: kept {d['kept']:,} of {d['rows_read']:,} (other labels skipped {d['skipped_other_labels']:,}, "
          f"duplicates removed {d['duplicates_removed']:,}, conflicting removed {d['conflicting_removed']:,})")
    for key in ("accuracy", "precision", "recall", "f1"):
        print(f"  {key:<9} {result[key]:.2%}")
    print(f"Saved model to {result['model_path']}")
    if result["train_rows"] + result["test_rows"] < 200:
        print("Reminder: this dataset is tiny, so these metrics are not meaningful evidence of real-world performance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
