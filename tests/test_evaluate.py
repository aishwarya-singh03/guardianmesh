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
    with pytest.raises(ValueError, match="'url' and 'label' columns"):
        load_rows(bad_header)
    bad_label = tmp_path / "b.csv"
    bad_label.write_text("url,label\nhttp://x.com,yes\n")
    with pytest.raises(ValueError, match="label must be one of 0, 1"):
        load_rows(bad_label)


def test_main_json_and_errors(tmp_path, capsys):
    f = tmp_path / "d.csv"
    f.write_text(f"url,label\n{PHISHY},1\n{CLEAN},0\n")
    assert main(["--csv", str(f), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["accuracy"] == 1.0
    assert main(["--csv", str(tmp_path / "missing.csv")]) == 2
    assert "error" in capsys.readouterr().err


def test_custom_columns_and_inverted_label(tmp_path):
    f = tmp_path / "big.csv"
    # dataset style: 'URL' / 'Label' columns, 0 = phishing, with a UTF-8 BOM
    f.write_text(f"URL,Label\n{PHISHY},0\n{CLEAN},1\n", encoding="utf-8-sig")
    rows = load_rows(f, url_col="url", label_col="label", phishing_label="0")
    assert rows == [(PHISHY, 1), (CLEAN, 0)]
    assert evaluate(rows)["accuracy"] == 1.0


def test_missing_column_error_lists_found_columns(tmp_path):
    f = tmp_path / "x.csv"
    f.write_text("link,tag\nx,1\n")
    with pytest.raises(ValueError, match="found: link, tag"):
        load_rows(f)


def test_phishing_label_must_be_binary(tmp_path):
    f = tmp_path / "y.csv"
    f.write_text(f"url,label\n{CLEAN},0\n")
    with pytest.raises(ValueError, match="phishing_label"):
        load_rows(f, phishing_label="2")


def test_cli_flags_for_custom_dataset(tmp_path, capsys):
    f = tmp_path / "z.csv"
    f.write_text(f"URL,Label\n{PHISHY},0\n{CLEAN},1\n")
    assert main(["--csv", str(f), "--url-col", "URL", "--label-col", "Label", "--phishing-label", "0", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["confusion"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}


def test_cli_kaggle_preset_end_to_end(tmp_path, capsys):
    f = tmp_path / "malicious_phish.csv"
    f.write_text(f"url,type\n{PHISHY},phishing\n{CLEAN},benign\nhttp://x.example/a.exe,malware\n{CLEAN},benign\n")
    assert main(["--csv", str(f), "--dataset", "malicious-urls", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["samples"] == 2 and out["data"]["skipped_other_labels"] == 1 and out["data"]["duplicates_removed"] == 1


def test_cli_preset_requires_csv(capsys):
    assert main(["--dataset", "malicious-urls"]) == 2
    assert "--dataset needs --csv" in capsys.readouterr().err
