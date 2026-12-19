import io
import json

from src.cli import main
from src.features import FEATURE_NAMES

PHISHY = "http://secure-login-account-verify.xyz/signin"
CLEAN = "https://www.python.org"


def test_url_text_output(capsys):
    assert main(["url", PHISHY]) == 0
    out = capsys.readouterr().out
    assert "Potential phishing" in out
    assert "Risk score:" in out
    assert "heuristic, not a probability" in out


def test_url_json_output_uses_risk_score(capsys):
    assert main(["--json", "url", PHISHY]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "Potential phishing"
    assert "risk_score" in data and "confidence" not in data
    assert data["method"] == "heuristic"


def test_url_features_flag_lists_all_features(capsys):
    assert main(["--json", "url", CLEAN, "--features"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert list(data["features"].keys()) == FEATURE_NAMES


def test_email_from_stdin(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("Urgent action required. Verify your account immediately and click here."),
    )
    assert main(["email", "-"]) == 0
    assert "Potential phishing" in capsys.readouterr().out


def test_clean_url_has_no_strong_indicators(capsys):
    assert main(["url", CLEAN]) == 0
    assert "No strong indicators" in capsys.readouterr().out


def test_fail_on_flag_exit_codes(capsys):
    assert main(["--fail-on-flag", "url", PHISHY]) == 1
    assert main(["--fail-on-flag", "url", CLEAN]) == 0


def test_empty_input_is_an_error(capsys):
    assert main(["url", "   "]) == 2
    assert "error" in capsys.readouterr().err
