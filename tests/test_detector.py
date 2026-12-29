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


def test_scheme_less_url_is_not_flagged_for_missing_https():
    result = scan_url("www.python.org/downloads")
    assert result["verdict"] == "No strong indicators"
    assert "The URL does not use HTTPS" not in result["reasons"]


def test_scheme_less_phishing_url_is_still_flagged_by_other_signals():
    result = scan_url("secure-login-account-verify.xyz/signin")
    assert result["verdict"] == "Potential phishing"
    assert "The domain uses a TLD commonly seen in suspicious links" in result["reasons"]
    assert "The URL does not use HTTPS" not in result["reasons"]


def test_explicit_http_still_reports_the_https_rules():
    result = scan_url("http://secure-login-account-verify.xyz/signin")
    assert "The URL does not use HTTPS" in result["reasons"]
    assert "A credential-related page is served over unencrypted HTTP" in result["reasons"]
