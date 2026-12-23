"""Evaluate the heuristic URL detector against a labelled CSV (columns: url,label).

Label 1 = phishing, 0 = legitimate. Defaults to the bundled demo file.

    python -m src.evaluate
    python -m src.evaluate --csv my_labelled_urls.csv --json
    python -m src.evaluate --csv data/raw/big.csv --url-col URL --label-col label --phishing-label 0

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


def _find_column(fieldnames: list[str], wanted: str) -> str | None:
    """Case-insensitive column lookup so 'URL' and 'url' both work."""
    for name in fieldnames:
        if name.strip().lower() == wanted.strip().lower():
            return name
    return None


def load_rows(
    path: Path,
    url_col: str = "url",
    label_col: str = "label",
    phishing_label: str = "1",
) -> list[tuple[str, int]]:
    """Read (url, label) pairs where label 1 means phishing.

    ``phishing_label`` says which raw value marks phishing in the file, so a
    dataset that uses 0 for phishing can be loaded without editing it.
    Raises ValueError on a missing column, a label other than 0/1, or no rows.
    """
    if phishing_label not in {"0", "1"}:
        raise ValueError("phishing_label must be '0' or '1'")
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        names = reader.fieldnames or []
        url_name, label_name = _find_column(names, url_col), _find_column(names, label_col)
        if url_name is None or label_name is None:
            raise ValueError(f"CSV must have '{url_col}' and '{label_col}' columns (found: {', '.join(names) or 'none'})")
        rows = []
        for i, row in enumerate(reader, start=2):
            url, raw = (row[url_name] or "").strip(), (row[label_name] or "").strip()
            if not url:
                continue
            if raw not in {"0", "1"}:
                raise ValueError(f"line {i}: label must be 0 or 1, got {raw!r}")
            rows.append((url, 1 if raw == phishing_label else 0))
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
    parser.add_argument("--url-col", default="url", help="name of the URL column (default: url)")
    parser.add_argument("--label-col", default="label", help="name of the label column (default: label)")
    parser.add_argument(
        "--phishing-label",
        choices=["0", "1"],
        default="1",
        help="raw label value that means phishing (default: 1); check your dataset's documentation",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        result = evaluate(load_rows(args.csv, args.url_col, args.label_col, args.phishing_label))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else format_report(result, args.csv.name))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
