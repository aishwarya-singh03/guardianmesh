# GuardianMesh: Project Report

Version 1.0.0 · December 2026

## 1. Summary

GuardianMesh is an educational phishing-awareness toolkit. It screens a URL or a piece of email text, returns a verdict with a heuristic risk score, and lists the exact signals that produced it. It ships as a Streamlit dashboard, a command-line tool, an evaluation script and a small training pipeline. Every verdict is explainable: the detector is a transparent rule set, not a black-box model.

**Status:** feature-complete for its scope. Evaluation on a large real dataset has not been run yet (see section 6), so this report makes no claim about real-world accuracy.

## 2. Goals and scope

- Show, clearly and honestly, which signals make a URL or an email look suspicious.
- Provide a reproducible workflow: scan, evaluate, train, all from the command line and covered by tests.
- Support real labelled datasets, in particular the Kaggle Malicious URLs dataset, without committing raw data to the repository.

Out of scope: production-grade protection, blocking or quarantining, network lookups (no URL is ever opened or fetched), and any claim of detecting unseen attacks.

## 3. Architecture

```text
                +----------------------+
 URL / email -> |  src/detector.py     | -> verdict, risk_score (0-98), reasons
                |  (heuristic rules)   |
                +----------+-----------+
                           ^
        +------------------+-------------------+
        |                  |                   |
 app/streamlit_app.py   src/cli.py        src/evaluate.py
 (dashboard, history)   (url, email,      (confusion matrix,
                         batch)            precision/recall/F1)

 src/data.py ----> loads labelled CSVs for src/evaluate.py and src/train_model.py
 src/features.py -> 26 lexical URL features
 src/train_model.py -> TF-IDF + Random Forest / Logistic Regression (joblib)
```

## 4. Components

**Detector (`src/detector.py`).** URL rules: not HTTPS (only when a scheme is written), credential keywords over plain HTTP, `@` in the network location, IP-address host, known link shorteners, suspicious TLDs, several hyphens in the hostname, unusually long URL, multiple credential-related keywords. Email rules: urgency or credential or reward phrases, links that are themselves suspicious, requests for passwords, OTPs or PINs, and generic greetings. The score is a rule count (18 points per URL signal, 24 per email signal plus a small phrase bonus, capped at 98). A score of 36 or more is reported as "Potential phishing". The score is **not** a probability and **not** a model confidence, and the code, CLI and dashboard all say so.

**Features (`src/features.py`).** 26 lexical URL features (lengths, character counts, digit ratio, hostname entropy, subdomain count, shortener flag and others), validated by 13 unit tests.

**Dashboard (`app/streamlit_app.py`).** URL and email scanners, verdict, risk score out of 100 with a tooltip, the signals behind it, an in-session history and CSV export. History lives in the session only and is never written to disk. The app was launched and exercised end to end, and smoke tests cover it.

**CLI (`src/cli.py`).** `url`, `email` (text or stdin) and `batch` (a file of URLs) with `--json`, `--csv`, `--features` and `--fail-on-flag` for scripts.

**Evaluation (`src/evaluate.py`).** Runs the detector over a labelled CSV and prints the confusion matrix, accuracy, precision, recall, F1 and every misclassified URL. It warns when the sample is small.

**Data loader (`src/data.py`).** Maps labels to phishing or legitimate, with a `malicious-urls` preset for the Kaggle dataset (`url`, `type`). It skips other classes on request, removes duplicate URLs and URLs with conflicting labels, and reports how many rows it kept or dropped, so train and test sets cannot share a URL.

**Training (`src/train_model.py`).** Character TF-IDF with Random Forest (small data) or Logistic Regression (large data), stratified split, optional stratified subsampling, held-out precision, recall and F1, models saved with joblib (git-ignored).

## 5. Data

| File | Rows | Nature |
|---|---|---|
| `data/demo_urls.csv` | 12 | illustrative URLs written for testing |
| `data/demo_emails.csv` | 26 | synthetic, identifier-free email texts |
| Kaggle Malicious URLs (`malicious_phish.csv`) | 651,191 | public dataset, CC0, downloaded by the user, not stored in this repo |

The Kaggle dataset has two columns, `url` and `type`, with classes benign (428,103), defacement (96,457), phishing (94,111) and malware (32,520). Its page states that it merges several public sources. The bundled demo files are **not** the original PhishStorm dataset.

## 6. Results and their limits

Demo run (`python -m src.evaluate`, 12 rows): 5 true positives, 0 false positives, 6 true negatives, 1 false negative (a shortener URL on `bit.ly` scored below the threshold). That is 91.67% accuracy, 100% precision and 83.33% recall on **twelve** hand-picked rows. This only shows that the pipeline works. It says nothing about real-world performance, and it should not be quoted as an accuracy figure.

Real-data evaluation: the loader, presets, training and evaluation commands are implemented and tested on synthetic files with the same schema, including a 200,000-row timing check (evaluation about 1.3 s, training on a 60,000-row sample about 7 s). They have not been run on the real Kaggle file, so no real-data metrics are reported here. When they are, they should be added with the dataset version, split method and the loader's skipped and duplicate counts.

## 7. Testing

66 automated tests (pytest) cover the detector, feature extractor, CLI, loader, evaluation, training, demo data and the Streamlit app. Four app smoke tests are skipped automatically when Streamlit is not installed.

## 8. Limitations

- The detector is rule-based. It will miss attacks that avoid these signals and will flag some legitimate links.
- No URL is resolved or fetched, so it cannot judge page content, redirects, domain age or reputation.
- The Kaggle dataset merges different sources, so formatting can differ between classes (for example whether a URL has a scheme). A model can learn those artifacts rather than phishing behaviour, so scores on it are specific to that dataset.
- Demo data is tiny and illustrative.
- Email analysis uses English phrases only.

## 9. Security and privacy

The repository contains no secrets, personal data, scan logs or trained model files. `.gitignore` excludes environment files, keys, `models/*.joblib`, `*.pkl` and `data/raw/`. Scan history stays in the browser session. Pickle files can execute code when loaded, which is why models are saved with joblib and should only be loaded when created or trusted by you.

## 10. Future work

1. Run the real Kaggle evaluation and publish metrics with their caveats.
2. Evaluate with a domain-level split to reduce source artifacts.
3. Add multilingual email phrases and basic header analysis.
4. Optional, opt-in reputation lookups, kept separate from the offline core.
