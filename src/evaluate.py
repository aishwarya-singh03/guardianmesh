"""Evaluate the heuristic URL detector against a labelled CSV (columns: url,label).

Label 1 = phishing, 0 = legitimate. Defaults to the bundled demo file.

    python -m src.evaluate
    python -m src.evaluate --csv my_labelled_urls.csv --json

The bundled demo file has only 12 rows, so its numbers only show that the
pipeline works. They are NOT evidence of real-world performance. Use properly
licensed, representative labelled data for any real evaluation.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .detector import scan_url

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = ROOT / "data" / "demo_urls.csv"
FLAGGED = "Potential phishing"


def load_rows(path: Path) -> list[tuple[str, int]]:
    """Read (url, label) pairs; raises ValueError on a bad header or label."""
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or not {"url", "label"} <= set(reader.fieldnames):
            raise ValueError("CSV must have 'url' and 'label' columns")
        rows = []
        for i, row in enumerate(reader, start=2):
            url, label = (row["url"] or "").strip(), (row["label"] or "").strip()
            if not url:
                continue
            if label not in {"0", "1"}:
                raise ValueError(f"line {i}: label must be 0 or 1, got {label!r}")
            rows.append((url, int(label)))
    if not rows:
        raise ValueError("CSV has no labelled rows")
    return rows


def _ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den else 0.0


def evaluate(rows: list[tuple[str, int]]) -> dict:
    tp = fp = tn = fn = 0
    errors = []
    for url, label in rows:
        predicted = 1 if scan_url(url)["verdict"] == FLAGGED else 0
        if predicted and label:
            tp += 1
        elif predicted and not label:
            fp += 1
            errors.append({"url": url, "label": label, "predicted": predicted})
        elif not predicted and label:
            fn += 1
            errors.append({"url": url, "label": label, "predicted": predicted})
        else:
            tn += 1
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    return {
        "samples": len(rows),
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": _ratio(tp + tn, len(rows)),
        "precision": precision,
        "recall": recall,
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "errors": errors,
        "method": "heuristic",
    }


def format_report(result: dict, source: str) -> str:
    c = result["confusion"]
    lines = [
        f"Heuristic detector evaluation on {source} ({result['samples']} rows)",
        f"  TP {c['tp']}  FP {c['fp']}  TN {c['tn']}  FN {c['fn']}",
        f"  accuracy  {result['accuracy']:.2%}",
        f"  precision {result['precision']:.2%}",
        f"  recall    {result['recall']:.2%}",
        f"  f1        {result['f1']:.2%}",
    ]
    if result["errors"]:
        lines.append("Misclassified:")
        lines.extend(
            f"  - {e['url']} (label {e['label']}, predicted {e['predicted']})" for e in result["errors"]
        )
    if result["samples"] < 200:
        lines.append(
            f"Note: only {result['samples']} rows. These numbers show the pipeline works; "
            "they are not evidence of real-world performance."
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="evaluate", description=__doc__.split("\n")[0])
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="labelled CSV (url,label)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        result = evaluate(load_rows(args.csv))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else format_report(result, args.csv.name))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
