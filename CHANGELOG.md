# Changelog

## Unreleased

### Added
- Streamlit dashboard (`app/streamlit_app.py`), heuristic URL and email detector (`src/detector.py`), optional demo training script, demo data and dataset guide. Demo data is illustrative, not the original PhishStorm dataset.
- Lexical URL feature extractor (`src/features.py`) with 26 features, plus 13 unit tests.

### Changed
- Detector output field `confidence` renamed to `risk_score`: it is a heuristic rule-count score, not a model confidence.
