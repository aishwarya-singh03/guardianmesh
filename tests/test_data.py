import pytest

from src.data import PRESETS, load_labelled, parse_values, resolve_options

KAGGLE = (
    "url,type\n"
    "https://www.python.org/,benign\n"
    "http://secure-login-verify.xyz/signin,phishing\n"
    "http://paypal-confirm.top/update,Phishing\n"      # label case differs
    "http://bad.example/shell.exe,malware\n"
    "http://hacked.example/index.php,defacement\n"
    "https://www.python.org/,benign\n"                  # exact duplicate
    "http://mixed.example/x,benign\n"
    "http://mixed.example/x,phishing\n"                 # conflicting labels
)


def _file(tmp_path, text=KAGGLE):
    f = tmp_path / "malicious_phish.csv"
    f.write_text(text, encoding="utf-8-sig")
    return f


def test_malicious_urls_preset_maps_phishing_vs_benign(tmp_path):
    opts = resolve_options("malicious-urls", None, None, None, None)
    rows, stats = load_labelled(_file(tmp_path), **opts)
    assert rows == [
        ("https://www.python.org/", 0),
        ("http://secure-login-verify.xyz/signin", 1),
        ("http://paypal-confirm.top/update", 1),
    ]
    assert stats.rows_read == 8
    assert stats.skipped_other_labels == 2      # malware + defacement
    assert stats.duplicates_removed == 1
    assert stats.conflicting_removed == 1
    assert stats.kept == 3


def test_positive_flag_can_treat_all_malicious_types_as_positive(tmp_path):
    opts = resolve_options("malicious-urls", None, None, "phishing,malware,defacement", None)
    rows, stats = load_labelled(_file(tmp_path), **opts)
    assert sum(label for _, label in rows) == 4 and stats.skipped_other_labels == 0


def test_positive_without_negative_treats_everything_else_as_negative(tmp_path):
    opts = resolve_options(None, "url", "type", "phishing", None)
    rows, _ = load_labelled(_file(tmp_path), **opts)
    assert dict(rows)["http://bad.example/shell.exe"] == 0


def test_strict_mode_rejects_unknown_labels(tmp_path):
    f = _file(tmp_path, "url,label\na.com,0\nb.com,maybe\n")
    with pytest.raises(ValueError, match="line 3: label must be one of 0, 1"):
        load_labelled(f, "url", "label")


def test_option_errors(tmp_path):
    with pytest.raises(ValueError, match="--negative needs --positive"):
        resolve_options(None, None, None, None, "benign")
    with pytest.raises(ValueError, match="unknown dataset preset"):
        resolve_options("nope", None, None, None, None)
    with pytest.raises(ValueError, match="both positive and negative"):
        load_labelled(_file(tmp_path), "url", "type", positive=("phishing",), negative=("phishing",))
    with pytest.raises(ValueError, match="expected at least one"):
        parse_values(" , ")


def test_preset_declares_expected_kaggle_schema():
    p = PRESETS["malicious-urls"]
    assert (p["text_col"], p["label_col"]) == ("url", "type")
    assert p["positive"] == ("phishing",) and p["negative"] == ("benign",)
