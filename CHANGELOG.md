# Changelog

## Unreleased

### Added
- `src/train_model.py` is now importable and testable: `--kind url|email`, `--data`, `--text-col`, `--label-col`, `--out-dir`; stratified split, held-out precision/recall/F1, input validation, plus 8 tests. Email training added.
- `data/demo_emails.csv`: 26 synthetic, identifier-free email samples (13 legitimate, 13 phishing) for tests and demos, plus 3 tests (identifier check looks for addresses and 6+ digit numbers).
- `src.evaluate` accepts real datasets: `--url-col`, `--label-col` and `--phishing-label` (case-insensitive columns, UTF-8 BOM, clearer errors), plus 4 tests.
- Smoke tests for the Streamlit dashboard (`tests/test_app.py`, 4 tests, skipped when Streamlit is not installed). The app was launched and checked end to end.
- Evaluation script (`python -m src.evaluate`): confusion matrix, precision, recall, F1 and misclassified URLs for the heuristic detector on any labelled CSV, plus 6 tests.
- `batch` command (`python -m src.cli batch urls.txt`): scan a list of URLs with text, `--csv` or `--json` output, plus 4 tests.
- Command-line interface (`src/cli.py`): scan a URL or email text from the terminal, with `--json`, `--features` and `--fail-on-flag`, plus 7 tests.
- Streamlit dashboard (`app/streamlit_app.py`), heuristic URL and email detector (`src/detector.py`), optional demo training script, demo data and dataset guide. Demo data is illustrative, not the original PhishStorm dataset.
- Lexical URL feature extractor (`src/features.py`) with 26 features, plus 13 unit tests.

### Changed
- Dashboard shows the risk score as `N / 100` instead of a percentage, since it is a heuristic score and not a probability.
- Replaced deprecated `use_container_width` with `width="stretch"`; requires `streamlit>=1.50`.
- Detector output field `confidence` renamed to `risk_score`: it is a heuristic rule-count score, not a model confidence.
