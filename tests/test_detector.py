from src.detector import scan_url, scan_email


def test_https_known_domain_has_no_strong_indicators():
    result = scan_url("https://www.python.org")
    assert result["verdict"] == "No strong indicators"


def test_suspicious_url_is_flagged():
    result = scan_url("http://secure-login-account-verify.xyz/signin")
    assert result["verdict"] == "Potential phishing"
    assert result["reasons"]


def test_urgent_email_is_flagged():
    result = scan_email("Urgent action required. Verify your account immediately and click here.")
    assert result["verdict"] == "Potential phishing"


def test_result_exposes_risk_score_not_confidence():
    for result in (scan_url("http://secure-login-account-verify.xyz/signin"),
                   scan_email("Urgent action required. Verify your account immediately.")):
        assert "risk_score" in result
        assert "confidence" not in result
        assert 0 <= result["risk_score"] <= 98
        assert result["method"] == "heuristic"
