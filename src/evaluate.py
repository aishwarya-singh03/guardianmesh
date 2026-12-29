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

from .data import PRESETS, load_labelled, resolve_options
from .detector import scan_url

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = ROOT / "data" / "demo_urls.csv"
FLAGGED = "Potential phishing"


def load_rows(
    path: Path,
    url_col: str = "url",
    label_col: str = "label",
    phishing_label: str = "1",
) -> list[tuple[str, int]]:
    """Read (url, label) pairs from a 0/1 label file, where label 1 means phishing.

    ``phishing_label`` says which raw value marks phishing in the file, so a
    dataset that uses 0 for phishing can be loaded without editing it.
    """
    if phishing_label not in {"0", "1"}:
        raise ValueError("phishing_label must be '0' or '1'")
    opts = resolve_options(None, url_col, label_col, None, None, phishing_label=phishing_label)
    return load_labelled(path, **opts)[0]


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
    if "data" in result:
        d = result["data"]
        lines.append(
            f"  data: kept {d['kept']:,} of {d['rows_read']:,} rows "
            f"(other labels skipped {d['skipped_other_labels']:,}, duplicates removed {d['duplicates_removed']:,}, "
            f"conflicting removed {d['conflicting_removed']:,})"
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
    parser.add_argument("--url-col", help="name of the URL column (default: url)")
    parser.add_argument("--label-col", help="name of the label column (default: label)")
    parser.add_argument(
        "--phishing-label",
        choices=["0", "1"],
        default="1",
        help="for 0/1 files: raw label value that means phishing (default: 1); check your dataset's documentation",
    )
    parser.add_argument(
        "--dataset",
        choices=sorted(PRESETS),
        help="preset for a known Kaggle dataset (columns and labels); needs --csv",
    )
    parser.add_argument("--positive", help="comma-separated label values that mean phishing, e.g. phishing,malware")
    parser.add_argument("--negative", help="comma-separated label values that mean legitimate, e.g. benign")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        if args.dataset and args.csv == DEFAULT_CSV:
            raise ValueError("--dataset needs --csv pointing at the downloaded file")
        opts = resolve_options(
            args.dataset, args.url_col, args.label_col, args.positive, args.negative,
            phishing_label=args.phishing_label,
        )
        rows, stats = load_labelled(args.csv, **opts)
        result = evaluate(rows)
        result["data"] = stats.as_dict()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else format_report(result, args.csv.name))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
