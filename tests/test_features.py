import pytest

from src.features import FEATURE_NAMES, extract_features


def test_feature_order_and_count():
    feats = extract_features("https://example.com/a")
    assert list(feats.keys()) == FEATURE_NAMES
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES))


def test_plain_https_site():
    f = extract_features("https://www.example.com/index.html")
    assert f["uses_https"] == 1
    assert f["has_ip_host"] == 0
    assert f["subdomain_count"] == 1  # "www"
    assert f["tld_length"] == 3
    assert f["suspicious_token_count"] == 0


def test_ip_host_detected():
    f = extract_features("http://192.168.0.1/login")
    assert f["has_ip_host"] == 1
    assert f["subdomain_count"] == 0
    assert f["tld_length"] == 0
    assert f["suspicious_token_count"] >= 1  # "login"


def test_at_symbol_and_double_slash():
    f = extract_features("http://example.com/redirect//http://evil.com@x.io")
    assert f["has_at_symbol"] == 1
    assert f["double_slash_in_path"] == 1


def test_shortener_flag():
    assert extract_features("https://bit.ly/3abcxyz")["is_shortener"] == 1
    assert extract_features("https://example.com/")["is_shortener"] == 0


def test_missing_scheme_is_handled():
    f = extract_features("example.com/login")
    assert f["hostname_length"] == len("example.com")
    assert f["uses_https"] == 0


def test_suspicious_tokens_counted():
    f = extract_features("http://secure-login.example.com/verify/account")
    assert f["suspicious_token_count"] >= 4  # secure, login, verify, account
    assert f["hostname_hyphens"] == 1


def test_digit_ratio_bounds():
    f = extract_features("http://a1b2c3.com/123456")
    assert 0 < f["digit_ratio"] < 1


def test_malformed_port_does_not_crash():
    f = extract_features("http://example.com:99999/x")
    assert f["has_port"] == 0


@pytest.mark.parametrize("bad", ["", "   ", None, 123])
def test_invalid_input_raises(bad):
    with pytest.raises(ValueError):
        extract_features(bad)
