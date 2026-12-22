"""Smoke tests for the Streamlit dashboard (skipped when streamlit is not installed)."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parents[1] / "app" / "streamlit_app.py")
PHISHY = "http://secure-login-account-verify.xyz/signin"


def _app() -> AppTest:
    return AppTest.from_file(APP, default_timeout=30).run()


def test_app_loads_without_errors():
    at = _app()
    assert not at.exception
    assert at.title[0].value.endswith("GuardianMesh")


def test_url_scan_shows_risk_score_out_of_100_not_percent():
    at = _app()
    at.text_input[0].set_value(PHISHY)
    at.button[0].click().run()
    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Verdict"] == "Potential phishing"
    assert metrics["Risk score"].endswith("/ 100") and "%" not in metrics["Risk score"]
    assert metrics["Total scans"] == "1" and metrics["Flagged"] == "1"


def test_empty_url_shows_warning_and_no_history():
    at = _app()
    at.button[0].click().run()
    assert at.warning and "Enter a URL" in at.warning[0].value
    assert len(at.session_state.history) == 0


def test_email_scan_is_recorded_in_history():
    at = _app()
    at.text_area[0].set_value("Urgent action required. Verify your account immediately and click here.")
    at.button[1].click().run()
    assert not at.exception
    assert at.session_state.history[0]["type"] == "Email"
    assert "risk_score" in at.session_state.history[0]
