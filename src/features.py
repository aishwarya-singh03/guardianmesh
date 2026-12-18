"""Lexical URL feature extraction for phishing detection.

Every feature is computed from the URL string alone: no network calls, no page
fetching. That keeps extraction fast and deterministic, and makes it testable.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at",
}
SUSPICIOUS_TOKENS = (
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "confirm", "password", "wallet", "free", "gift",
)

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "has_ip_host",
    "has_at_symbol",
    "uses_https",
    "has_port",
    "count_dots",
    "count_hyphens",
    "count_underscores",
    "count_slashes",
    "count_question_marks",
    "count_equals",
    "count_ampersands",
    "count_percent",
    "count_digits",
    "digit_ratio",
    "subdomain_count",
    "hostname_hyphens",
    "hostname_digits",
    "hostname_entropy",
    "is_shortener",
    "suspicious_token_count",
    "double_slash_in_path",
    "tld_length",
]


def _normalise(url: str) -> str:
    """Add a scheme if missing so urlparse puts the host in netloc."""
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def extract_features(url: str) -> dict[str, float]:
    """Return an ordered dict of numeric features for one URL."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")

    raw = url.strip()
    parsed = urlparse(_normalise(raw))
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    labels = [p for p in host.split(".") if p]
    is_ip = _is_ip(host)
    # Subdomains = labels before the registrable domain (last two labels).
    subdomain_count = 0 if is_ip else max(len(labels) - 2, 0)
    tld = "" if is_ip or len(labels) < 2 else labels[-1]

    lowered = raw.lower()
    digits = sum(ch.isdigit() for ch in raw)

    feats = {
        "url_length": len(raw),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "has_ip_host": int(is_ip),
        "has_at_symbol": int("@" in raw),
        "uses_https": int(parsed.scheme == "https"),
        "has_port": int(parsed.port is not None) if _safe_port(parsed) else 0,
        "count_dots": raw.count("."),
        "count_hyphens": raw.count("-"),
        "count_underscores": raw.count("_"),
        "count_slashes": raw.count("/"),
        "count_question_marks": raw.count("?"),
        "count_equals": raw.count("="),
        "count_ampersands": raw.count("&"),
        "count_percent": raw.count("%"),
        "count_digits": digits,
        "digit_ratio": round(digits / len(raw), 4),
        "subdomain_count": subdomain_count,
        "hostname_hyphens": host.count("-"),
        "hostname_digits": sum(ch.isdigit() for ch in host),
        "hostname_entropy": round(_entropy(host), 4),
        "is_shortener": int(host in SHORTENERS),
        "suspicious_token_count": sum(lowered.count(t) for t in SUSPICIOUS_TOKENS),
        "double_slash_in_path": int("//" in path),
        "tld_length": len(tld),
    }
    # Guarantee column order matches FEATURE_NAMES.
    return {name: feats[name] for name in FEATURE_NAMES}


def _safe_port(parsed) -> bool:
    """parsed.port raises ValueError on malformed ports like ':99999'."""
    try:
        parsed.port
        return True
    except ValueError:
        return False
