import csv
from collections import Counter
from pathlib import Path

from src.detector import scan_email

DATA = Path(__file__).resolve().parents[1] / "data" / "demo_emails.csv"


def _rows():
    with open(DATA, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_demo_emails_are_balanced_and_binary():
    rows = _rows()
    assert list(rows[0].keys()) == ["text", "label"]
    assert Counter(r["label"] for r in rows) == {"0": 13, "1": 13}


def test_demo_emails_contain_no_personal_identifiers():
    for r in _rows():
        assert "@" not in r["text"] and not any(c.isdigit() for c in r["text"].replace("24/7", ""))


def test_every_demo_email_scans_with_risk_score():
    for r in _rows():
        result = scan_email(r["text"])
        assert "risk_score" in result and "confidence" not in result
