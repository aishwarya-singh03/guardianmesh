"""Command-line interface for GuardianMesh.

Examples:
    python -m src.cli url "http://secure-login-account-verify.xyz/signin"
    python -m src.cli url "https://www.python.org" --features --json
    echo "Urgent action required. Verify your account." | python -m src.cli email -

The risk score is a heuristic rule-count score, not a probability and not a
trained-model confidence.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys

from .detector import scan_email, scan_url
from .features import extract_features

FLAGGED = "Potential phishing"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardianmesh",
        description="Screen a URL or email text for phishing indicators (heuristic demo).",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument(
        "--fail-on-flag",
        action="store_true",
        help="exit with status 1 when the input is flagged as potential phishing",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    url = sub.add_parser("url", help="scan a URL")
    url.add_argument("value", help="the URL to scan")
    url.add_argument("--features", action="store_true", help="also print the lexical URL features")

    batch = sub.add_parser("batch", help="scan many URLs from a file (one per line)")
    batch.add_argument("file", help="text file with one URL per line, or '-' for stdin")
    batch.add_argument("--csv", action="store_true", help="print CSV instead of text/JSON")

    email = sub.add_parser("email", help="scan email text")
    email.add_argument("text", help="the email text, or '-' to read it from stdin")
    return parser


def _format_text(result: dict) -> str:
    lines = [
        f"Verdict:    {result['verdict']}",
        f"Risk score: {result['risk_score']:.0f} (heuristic, not a probability)",
    ]
    if result["reasons"]:
        lines.append("Signals:")
        lines.extend(f"  - {reason}" for reason in result["reasons"])
    else:
        lines.append("Signals:    none found (this does not guarantee the content is safe)")
    features = result.get("features")
    if features:
        lines.append("Features:")
        lines.extend(f"  {name}: {value}" for name, value in features.items())
    return "\n".join(lines)


def _read_urls(source: str) -> list[str]:
    """Return non-empty, non-comment lines from a file or stdin."""
    raw = sys.stdin.read() if source == "-" else open(source, encoding="utf-8").read()
    return [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def _run_batch(args) -> int:
    try:
        urls = _read_urls(args.file)
    except OSError as exc:
        print(f"error: cannot read {args.file}: {exc.strerror}", file=sys.stderr)
        return 2
    if not urls:
        print("error: no URLs found in the input", file=sys.stderr)
        return 2

    results = [{"url": u, **scan_url(u)} for u in urls]
    if args.json:
        print(json.dumps(results, indent=2))
    elif args.csv:
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["url", "verdict", "risk_score", "signals"])
        for r in results:
            writer.writerow([r["url"], r["verdict"], r["risk_score"], " | ".join(r["reasons"])])
    else:
        for r in results:
            print(f"{r['risk_score']:>3.0f}  {r['verdict']:<21} {r['url']}")
        flagged = sum(r["verdict"] == FLAGGED for r in results)
        print(f"\n{flagged} of {len(results)} flagged (heuristic score, not a probability)")

    if args.fail_on_flag and any(r["verdict"] == FLAGGED for r in results):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "batch":
        return _run_batch(args)

    if args.command == "url":
        value = args.value.strip()
        if not value:
            print("error: the URL is empty", file=sys.stderr)
            return 2
        result = scan_url(value)
        if args.features:
            result = {**result, "features": extract_features(value)}
    else:
        text = sys.stdin.read() if args.text == "-" else args.text
        if not text.strip():
            print("error: the email text is empty", file=sys.stderr)
            return 2
        result = scan_email(text.strip())

    print(json.dumps(result, indent=2) if args.json else _format_text(result))
    if args.fail_on_flag and result["verdict"] == FLAGGED:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
