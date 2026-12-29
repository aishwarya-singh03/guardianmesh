"""Load labelled URL datasets into (text, 0/1) pairs, 1 = positive (phishing).

Handles plain 0/1 label files and multi-class files such as the Kaggle
"Malicious URLs dataset" (columns ``url`` and ``type`` with the classes
benign, defacement, phishing and malware).
"""
from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

PRESETS: dict[str, dict] = {
    # Kaggle sid321axn/malicious-urls-dataset, file malicious_phish.csv (CC0).
    # defacement and malware rows are skipped unless --positive says otherwise.
    "malicious-urls": {
        "text_col": "url",
        "label_col": "type",
        "positive": ("phishing",),
        "negative": ("benign",),
    },
}


@dataclass
class LoadStats:
    rows_read: int = 0
    skipped_other_labels: int = 0
    duplicates_removed: int = 0
    conflicting_removed: int = 0
    kept: int = 0

    def summary(self) -> str:
        return (
            f"kept {self.kept:,} of {self.rows_read:,} rows "
            f"(other labels skipped {self.skipped_other_labels:,}, "
            f"duplicates removed {self.duplicates_removed:,}, "
            f"conflicting labels removed {self.conflicting_removed:,})"
        )

    def as_dict(self) -> dict:
        return asdict(self)


def parse_values(text: str | None) -> tuple[str, ...] | None:
    """Turn 'phishing, malware' into ('phishing', 'malware'); None stays None."""
    if text is None:
        return None
    values = tuple(v.strip() for v in text.split(",") if v.strip())
    if not values:
        raise ValueError("expected at least one label value")
    return values


def _find_column(fieldnames: list[str], wanted: str) -> str | None:
    for name in fieldnames:
        if name.strip().lower() == wanted.strip().lower():
            return name
    return None


def load_labelled(
    path: Path,
    text_col: str = "url",
    label_col: str = "label",
    positive: Iterable[str] = ("1",),
    negative: Iterable[str] | None = ("0",),
    strict: bool = True,
) -> tuple[list[tuple[str, int]], LoadStats]:
    """Read (text, 1 if positive else 0) pairs.

    Label matching is case-insensitive. With ``negative=None`` every label that
    is not positive counts as negative. With ``strict=True`` an unknown or empty
    label is an error; otherwise such rows are skipped and counted. Exact
    duplicate URLs are collapsed, and URLs that appear with conflicting labels
    are dropped, so the same URL cannot land in both train and test sets.
    """
    pos = {v.strip().lower() for v in positive}
    neg = None if negative is None else {v.strip().lower() for v in negative}
    if not pos or (neg is not None and not neg):
        raise ValueError("positive and negative label lists cannot be empty")
    if neg is not None and pos & neg:
        raise ValueError(f"labels listed as both positive and negative: {sorted(pos & neg)}")

    stats = LoadStats()
    seen: dict[str, int] = {}
    conflicts: set[str] = set()
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        names = reader.fieldnames or []
        text_name, label_name = _find_column(names, text_col), _find_column(names, label_col)
        if text_name is None or label_name is None:
            raise ValueError(
                f"CSV must have '{text_col}' and '{label_col}' columns (found: {', '.join(names) or 'none'})"
            )
        for i, row in enumerate(reader, start=2):
            text = (row[text_name] or "").strip()
            if not text:
                continue
            stats.rows_read += 1
            raw = (row[label_name] or "").strip().lower()
            if raw in pos:
                label = 1
            elif raw and (neg is None or raw in neg):
                label = 0
            elif strict:
                allowed = sorted(pos | (neg or set()))
                raise ValueError(f"line {i}: label must be one of {', '.join(allowed)}, got {raw!r}")
            else:
                stats.skipped_other_labels += 1
                continue
            if text in seen:
                if seen[text] == label:
                    stats.duplicates_removed += 1
                else:
                    conflicts.add(text)
            else:
                seen[text] = label

    rows = [(u, lab) for u, lab in seen.items() if u not in conflicts]
    stats.conflicting_removed = len(conflicts)
    stats.kept = len(rows)
    if not rows:
        raise ValueError("CSV has no labelled rows")
    return rows, stats


def resolve_options(
    dataset: str | None,
    text_col: str | None,
    label_col: str | None,
    positive: str | None,
    negative: str | None,
    default_text_col: str = "url",
    phishing_label: str = "1",
) -> dict:
    """Combine a preset, explicit flags and legacy 0/1 handling into load_labelled kwargs."""
    if dataset is not None and dataset not in PRESETS:
        raise ValueError(f"unknown dataset preset {dataset!r}; choose from {sorted(PRESETS)}")
    if negative and not positive:
        raise ValueError("--negative needs --positive")
    preset = PRESETS.get(dataset) if dataset else None
    out = {
        "text_col": text_col or (preset["text_col"] if preset else default_text_col),
        "label_col": label_col or (preset["label_col"] if preset else "label"),
    }
    if positive:
        out["positive"] = parse_values(positive)
        out["negative"] = parse_values(negative) if negative else (preset["negative"] if preset else None)
        out["strict"] = False
    elif preset:
        out.update(positive=preset["positive"], negative=preset["negative"], strict=False)
    else:
        out.update(positive=(phishing_label,), negative=("1" if phishing_label == "0" else "0",), strict=True)
    return out
