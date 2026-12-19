# Changelog

## Unreleased

### Added
- Command-line interface (`src/cli.py`): scan a URL or email text from the terminal, with `--json`, `--features` and `--fail-on-flag`, plus 7 tests.
- Streamlit dashboard (`app/streamlit_app.py`), heuristic URL and email detector (`src/detector.py`), optional demo training script, demo data and dataset guide. Demo data is illustrative, not the original PhishStorm dataset.
- Lexical URL feature extractor (`src/features.py`) with 26 features, plus 13 unit tests.

### Changed
- Detector output field `confidence` renamed to `risk_score`: it is a heuristic rule-count score, not a model confidence.
