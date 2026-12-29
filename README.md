# GuardianMesh — Real-Time Phishing Detection System

GuardianMesh is an educational Python + Streamlit prototype for screening suspicious URLs and email text. It presents explainable warning signals and keeps a session-level scan history.

> **Important:** This repository is a clean, runnable reconstruction based on the project description available to the author. It is not a recovered copy of the original 2024 source code. The bundled URL examples are illustrative demo data, not the original `phishstorm_dataset.csv`; the included detector uses transparent heuristics by default. Do not describe its demo scores as validated model accuracy or production security confidence.

> **Status: v1.0.0, feature-complete for its scope.** See [docs/REPORT.md](docs/REPORT.md) for the full project report. Real-data metrics on the Kaggle dataset have not been produced yet, so this project makes no claim about real-world accuracy.

## Features

- URL screening for HTTP-only links, IP-based hosts, link shorteners, suspicious TLDs, long URLs, and credential-related keywords.
- Email-text screening for urgency, credential requests, payment language, generic greetings, and suspicious embedded links.
- Streamlit dashboard with verdicts, heuristic risk scores, reasons, scan history, and CSV export.
- Scan results contain `verdict`, `risk_score`, `reasons` and `method`. `risk_score` (0-98) is a heuristic rule-count score, not a probability and not a model confidence.
- `src/features.py`: a standalone lexical URL feature extractor (26 numeric features such as length, IP host, subdomain depth, hostname entropy, suspicious tokens). It uses only the URL string and is not yet wired into the dashboard detector.
- Optional scikit-learn URL model training pipeline using a tiny illustrative dataset.
- Unit tests for the baseline detector.

## Screenshots

**Dashboard**

![GuardianMesh dashboard home with the URL and email scanners](docs/images/01-dashboard-home.png)

**A flagged URL, with the signals behind the verdict**

![A phishing-looking URL scanned: verdict Potential phishing, risk score 90 out of 100, five signals listed](docs/images/02-url-scan-flagged.png)

**An email scan and the session history**

![An urgent email scanned, with three scans listed in the threat history table](docs/images/03-email-scan-and-history.png)

_The risk score is a heuristic rule-count score out of 100, not a probability. Screenshots were taken from the running app on demo inputs._

## Project structure

```text
GuardianMesh/
├── app/
│   └── streamlit_app.py
├── data/
│   ├── demo_emails.csv
│   └── demo_urls.csv
├── docs/
│   ├── DATASET_GUIDE.md
│   ├── REPORT.md
│   └── images/             # dashboard screenshots
├── models/                 # generated model is ignored by Git
├── src/
│   ├── __init__.py
│   ├── cli.py
│   ├── data.py
│   ├── detector.py
│   ├── evaluate.py
│   ├── features.py
│   └── train_model.py
├── tests/
│   ├── conftest.py
│   ├── test_app.py
│   ├── test_cli.py
│   ├── test_data.py
│   ├── test_demo_emails.py
│   ├── test_detector.py
│   ├── test_evaluate.py
│   └── test_features.py
├── CHANGELOG.md
├── LICENSE
├── CONTRIBUTING.md
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Run locally

**You need:** Python 3.10 or newer (tested on 3.13) and git. Everything runs offline on your own computer, and no URL is ever opened or fetched.

**1. Get the code**

```bash
git clone https://github.com/aishwarya-singh03/guardianmesh.git
cd guardianmesh
```

**2. Create a virtual environment and install the dependencies**

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**3. Launch the dashboard**

```bash
streamlit run app/streamlit_app.py
```

Your browser opens at <http://localhost:8501>. If it does not, paste that address into the browser yourself. On the very first run Streamlit may ask for an email address: just press Enter to skip it. Stop the app with `Ctrl+C`.

**4. Try it**

- URL scanner: `http://secure-login-account-verify.xyz/signin` should show **Potential phishing**; `https://www.python.org` should show **No strong indicators**.
- Email scanner: `Urgent action required. Verify your account immediately and click here to reset your password.` should be flagged with two signals.

Never type a real password or private message into any demo tool.

**5. Check that everything works (optional)**

```bash
pytest -q
```

You should see all tests pass (the 4 dashboard tests are skipped automatically if Streamlit is not installed).

**Troubleshooting**

| Problem | Fix |
|---|---|
| `streamlit: command not found` | Activate the virtual environment first (step 2), then run `pip install -r requirements.txt` again. |
| `No module named src` when running the CLI | Run commands from the project folder, for example `python -m src.cli url "https://example.com"`. |
| Port 8501 is busy | `streamlit run app/streamlit_app.py --server.port 8502` |
| Old Python version errors | Use Python 3.10 or newer (`python --version`). |

## Command-line use

```bash
python -m src.cli url "http://secure-login-account-verify.xyz/signin"
python -m src.cli --json url "https://www.python.org" --features
echo "Urgent action required. Verify your account." | python -m src.cli email -
```

To scan a whole list (one URL per line, `#` for comments), use `batch`:

```bash
python -m src.cli batch urls.txt          # score, verdict and URL per line
python -m src.cli batch urls.txt --csv    # CSV with the signals column
python -m src.cli --json batch urls.txt   # JSON array
```

Add `--fail-on-flag` to exit with status 1 when the input is flagged, which is handy in scripts. The `risk_score` is a heuristic rule-count score, not a probability.

## Evaluating the detector

```bash
python -m src.evaluate                          # bundled 12-row demo file
python -m src.evaluate --csv my_urls.csv --json # your own labelled data (url,label; 1 = phishing)
```

For a real labelled dataset (for example a Kaggle CSV you downloaded yourself, kept under `data/raw/`, which is git-ignored), name its columns and say which raw label means phishing. Check the dataset's documentation for that, since some files use 0 for phishing:

```bash
python -m src.evaluate --csv data/raw/dataset.csv --url-col URL --label-col label --phishing-label 0
```

Prints the confusion matrix, accuracy, precision, recall, F1 and every misclassified URL. The bundled file is tiny and only proves the pipeline runs, so its numbers are not evidence of real-world performance. Evaluate on properly licensed, representative data before drawing any conclusion.

**Demo data:** `data/demo_urls.csv` (12 rows) and `data/demo_emails.csv` (26 synthetic email texts) are illustrative samples written for testing. They are not the original PhishStorm dataset and say nothing about real-world accuracy.

## Using the Kaggle Malicious URLs dataset

[Malicious URLs dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) by Manu Siddhartha (CC0, public domain): one file, `malicious_phish.csv`, 651,191 URLs in two columns, `url` and `type` (benign 428,103 · defacement 96,457 · phishing 94,111 · malware 32,520). The dataset page says it merges several public sources, including ISCX-URL-2016, PhishTank and PhishStorm.

Download it yourself (the raw CSV is not stored in this repo) and keep it under `data/raw/`, which is git-ignored:

```python
import kagglehub
path = kagglehub.dataset_download("sid321axn/malicious-urls-dataset")
print(path)  # copy malicious_phish.csv from here to data/raw/
```

```bash
# heuristic detector on the real data (phishing = 1, benign = 0; defacement and malware rows are skipped)
python -m src.evaluate --dataset malicious-urls --csv data/raw/malicious_phish.csv

# treat every malicious type as positive instead
python -m src.evaluate --dataset malicious-urls --csv data/raw/malicious_phish.csv --positive phishing,malware,defacement

# train a light model on a stratified 100k sample, with a held-out test split
python src/train_model.py --dataset malicious-urls --data data/raw/malicious_phish.csv --model logreg --max-rows 100000
```

The loader reports how many rows it kept, skipped, de-duplicated and dropped for conflicting labels. Read those numbers before trusting a result. Because the data is merged from different sources, formatting can differ between classes (for example whether a URL has a scheme), so a model can learn those source artifacts instead of phishing behaviour. Treat any score as specific to this dataset, report precision, recall and F1 rather than accuracy alone, and do not describe it as real-world performance. No metrics from this dataset are published in this README until they have been produced from the real file.

## Optional model-training demo

```bash
python src/train_model.py                 # URL model from data/demo_urls.csv
python src/train_model.py --kind email    # email model from data/demo_emails.csv
python src/train_model.py --data my.csv --text-col url --label-col label
```

This trains a character-TF-IDF + Random Forest pipeline on a stratified split, prints held-out accuracy, precision, recall and F1, and saves `models/<kind>_model.joblib` (git-ignored). It demonstrates the training workflow only; the bundled samples are far too small to establish generalisation or a meaningful accuracy figure, and the script says so. Only load model files you created or trust. The dashboard's verdicts come from the explainable heuristic detector, not from these models.

## Tests

```bash
pytest -q
```

## Dataset format for replacing the demo data

See [`docs/DATASET_GUIDE.md`](docs/DATASET_GUIDE.md). Use a dataset you are permitted to use, check its licence, remove sensitive information, and document its provenance. Keep train/test separation by domain or source where possible to reduce leakage.

## Limitations and safe use

- A low risk score does **not** mean a URL or message is safe.
- Heuristic rules can produce false positives and false negatives.
- The project does not visit submitted URLs, fetch page contents, or submit email content to a third party.
- Do not paste private, confidential, or personally identifiable email content into a demo deployment.
- Before production use, add a representative labelled dataset, robust validation, calibration, monitoring, abuse controls, and security review.

## Suggested GitHub description

`Streamlit-based phishing awareness prototype for URL and email screening with explainable indicators, risk scoring, and scan-history export.`

## License

Released under the [MIT License](LICENSE). No third-party dataset is bundled here; datasets you download (for example from Kaggle) keep their own licences.
