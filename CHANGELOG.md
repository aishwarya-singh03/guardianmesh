# Changelog

## Unreleased - 2026-12-30

### Added
- GitHub Actions workflow (`.github/workflows/tests.yml`) that runs the test suite on every push and pull request, on Python 3.10 and 3.12.

## 1.0.0 - 2026-12-29

First complete release. Adds `docs/REPORT.md`, the final project report.

### Added
- MIT `LICENSE` file, so others can legally use, modify and share the project.
- Dashboard screenshots (`docs/images/`) and a step-by-step setup guide for macOS, Linux and Windows with troubleshooting; fixed the placeholder clone URL and folder name in the README. The setup was verified from a fresh clone.
- Support for the Kaggle Malicious URLs dataset (`url`, `type` columns): new shared loader `src/data.py` with a `malicious-urls` preset, `--positive` / `--negative` label mapping, case-insensitive labels, duplicate and conflicting-label removal, and load statistics. Used by both `src.evaluate` and `src/train_model.py`.
- `src/train_model.py`: `--model logreg` (light model for large data), `--max-rows` (stratified subsample), `--dataset`, `--positive`, `--negative`.
- 15 new tests (66 total).
- `src/train_model.py` is now importable and testable: `--kind url|email`, `--data`, `--text-col`, `--label-col`, `--out-dir`; stratified split, held-out precision/recall/F1, input validation, plus 8 tests. Email training added.
- `data/demo_emails.csv`: 26 synthetic, identifier-free email samples (13 legitimate, 13 phishing) for tests and demos, plus 3 tests (identifier check looks for addresses and 6+ digit numbers).
- `src.evaluate` accepts real datasets: `--url-col`, `--label-col` and `--phishing-label` (case-insensitive columns, UTF-8 BOM, clearer errors), plus 4 tests.
- Smoke tests for the Streamlit dashboard (`tests/test_app.py`, 4 tests, skipped when Streamlit is not installed). The app was launched and checked end to end.
- Evaluation script (`python -m src.evaluate`): confusion matrix, precision, recall, F1 and misclassified URLs for the heuristic detector on any labelled CSV, plus 6 tests.
- `batch` command (`python -m src.cli batch urls.txt`): scan a list of URLs with text, `--csv` or `--json` output, plus 4 tests.
- Command-line interface (`src/cli.py`): scan a URL or email text from the terminal, with `--json`, `--features` and `--fail-on-flag`, plus 7 tests.
- Streamlit dashboard (`app/streamlit_app.py`), heuristic URL and email detector (`src/detector.py`), optional demo training script, demo data and dataset guide. Demo data is illustrative, not the original PhishStorm dataset.
- Lexical URL feature extractor (`src/features.py`) with 26 features, plus 13 unit tests.

### Fixed
- URL detector no longer reports "does not use HTTPS" (or the HTTP credential-page rule) for URLs given without a scheme, because the protocol is unknown. Rules apply only to an explicit `http://` or other scheme.

### Changed
- Dashboard shows the risk score as `N / 100` instead of a percentage, since it is a heuristic score and not a probability.
- Replaced deprecated `use_container_width` with `width="stretch"`; requires `streamlit>=1.50`.
- Detector output field `confidence` renamed to `risk_score`: it is a heuristic rule-count score, not a model confidence.
