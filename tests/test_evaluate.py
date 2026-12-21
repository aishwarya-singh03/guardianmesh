import json

import pytest

from src.evaluate import DEFAULT_CSV, evaluate, format_report, load_rows, main

PHISHY = "http://secure-login-account-verify.xyz/signin"
CLEAN = "https://www.python.org"


def test_perfect_split_metrics():
    r = evaluate([(PHISHY, 1), (CLEAN, 0)])
    assert r["confusion"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}
    assert r["accuracy"] == r["precision"] == r["recall"] == r["f1"] == 1.0
    assert r["errors"] == []


def test_errors_are_reported():
    r = evaluate([(CLEAN, 1), (PHISHY, 0)])  # labels deliberately swapped
    assert r["confusion"] == {"tp": 0, "fp": 1, "tn": 0, "fn": 1}
    assert r["precision"] == r["recall"] == r["f1"] == 0.0
    assert {e["url"] for e in r["errors"]} == {CLEAN, PHISHY}


def test_demo_csv_loads_and_runs():
    rows = load_rows(DEFAULT_CSV)
    assert len(rows) == 12 and {label for _, label in rows} == {0, 1}
    assert evaluate(rows)["samples"] == 12


def test_small_sample_warning_in_report():
    text = format_report(evaluate([(PHISHY, 1), (CLEAN, 0)]), "x.csv")
    assert "not evidence of real-world performance" in text


def test_load_rows_rejects_bad_input(tmp_path):
    bad_header = tmp_path / "a.csv"
    bad_header.write_text("link,tag\nx,1\n")
    with pytest.raises(ValueError, match="'url' and 'label'"):
        load_rows(bad_header)
    bad_label = tmp_path / "b.csv"
    bad_label.write_text("url,label\nhttp://x.com,yes\n")
    with pytest.raises(ValueError, match="label must be 0 or 1"):
        load_rows(bad_label)


def test_main_json_and_errors(tmp_path, capsys):
    f = tmp_path / "d.csv"
    f.write_text(f"url,label\n{PHISHY},1\n{CLEAN},0\n")
    assert main(["--csv", str(f), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["accuracy"] == 1.0
    assert main(["--csv", str(tmp_path / "missing.csv")]) == 2
    assert "error" in capsys.readouterr().err
