"""Transparent baseline phishing indicators for URLs and email text.

This is a demo heuristic, not a production-grade security classifier.

Each scan returns a dict with ``verdict``, ``risk_score``, ``reasons`` and ``method``.
``risk_score`` (0-98) is a rule-count heuristic score. It is NOT a probability and
NOT a trained-model confidence.
"""
from __future__ import annotations
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly"}
SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".work", ".gq", ".tk", ".ml", ".cf"}
URL_KEYWORDS = ("login", "verify", "update", "secure", "account", "password", "signin", "confirm", "wallet", "bank")
EMAIL_PHRASES = (
    "verify your account", "account will be suspended", "click here", "urgent action",
    "reset your password", "confirm your identity", "wire transfer", "gift card",
    "you have won", "immediately", "payment failed",
)


_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _normalise_url(value: str) -> str:
    value = value.strip()
    if not _SCHEME.match(value):
        value = "http://" + value
    return value


def scan_url(value: str) -> dict:
    """Return a heuristic risk score and human-readable indicators for a URL."""
    raw = value.strip()
    # Many datasets list URLs without a scheme. Then the protocol is unknown, so
    # the HTTP/HTTPS rules below apply only when the scheme was written out.
    has_scheme = bool(_SCHEME.match(raw))
    parsed = urlparse(_normalise_url(raw))
    host = (parsed.hostname or "").lower()
    reasons: list[str] = []
    if not host:
        reasons.append("The URL could not be parsed as a valid hostname")
    if has_scheme and parsed.scheme.lower() != "https":
        reasons.append("The URL does not use HTTPS")
    if "@" in parsed.netloc:
        reasons.append("An @ symbol appears in the network location")
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        reasons.append("The hostname is an IP address rather than a domain name")
    if host in SHORTENERS:
        reasons.append("The URL uses a known link-shortening domain")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        reasons.append("The domain uses a TLD commonly seen in suspicious links")
    if host.count("-") >= 2:
        reasons.append("The hostname contains multiple hyphens")
    if len(raw) > 100:
        reasons.append("The URL is unusually long")
    if sum(1 for kw in URL_KEYWORDS if kw in raw.lower()) >= 2:
        reasons.append("The URL contains multiple account or credential-related keywords")
    if has_scheme and parsed.scheme.lower() == "http" and any(k in raw.lower() for k in ("login", "password", "bank", "account")):
        reasons.append("A credential-related page is served over unencrypted HTTP")
    # Simple explainable score; deliberately labelled as a heuristic risk score.
    score = min(98, len(reasons) * 18)
    return {"verdict": "Potential phishing" if score >= 36 else "No strong indicators", "risk_score": float(score), "reasons": reasons, "method": "heuristic"}


def scan_email(value: str) -> dict:
    """Scan email text for common social-engineering indicators."""
    text = value.lower()
    reasons: list[str] = []
    matched = [phrase for phrase in EMAIL_PHRASES if phrase in text]
    if matched:
        reasons.append("Urgency, credential, payment, or reward language detected: " + ", ".join(matched[:5]))
    urls = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", value, flags=re.I)
    suspicious_links = [u.rstrip(".,);]") for u in urls if scan_url(u.rstrip(".,);]"))["verdict"] == "Potential phishing"]
    if suspicious_links:
        reasons.append(f"The message contains {len(suspicious_links)} link(s) with multiple suspicious URL indicators")
    if re.search(r"\b(password|otp|one[- ]time code|cvv|pin)\b", text):
        reasons.append("The message asks about sensitive authentication or payment information")
    if re.search(r"\b(dear (customer|user|account holder))\b", text):
        reasons.append("The greeting is generic rather than personalised")
    score = min(98, len(reasons) * 24 + min(12, len(matched) * 3))
    return {"verdict": "Potential phishing" if score >= 36 else "No strong indicators", "risk_score": float(score), "reasons": reasons, "method": "heuristic"}
