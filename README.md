# GuardianMesh

A phishing URL detector, built step by step. Given a URL, it extracts lexical features and (in later steps) classifies it as legitimate or phishing, with a confidence score.

> **Status: work in progress.** This is a clean rewrite of an earlier university practical-training project (2025). The rewrite is being built in small, tested steps, so this README only lists what exists today.

## What works today

- `guardianmesh.extract_features(url)` turns a URL into 26 numeric features (length, IP host, subdomain depth, hyphens, digit ratio, hostname entropy, URL shorteners, suspicious tokens like `login` and `verify`, and more).
- It uses only the URL string: no network calls, no page fetching, so it is fast and deterministic.
- 13 unit tests cover normal URLs, IP hosts, missing schemes, shorteners, malformed ports and invalid input.

```python
from guardianmesh import extract_features

extract_features("http://secure-login.example.com/verify/account")
```

## Run the tests

```bash
pip install -r requirements.txt
python -m pytest -q
```

## Roadmap

1. URL feature extraction and tests (done)
2. Dataset loader and training script, with a documented train/test split
3. Evaluation report: accuracy, precision, recall and F1 on a held-out set
4. Flask API: `POST /analyze_url` returns a label and a confidence score
5. Simple web UI
6. Email text detection (separate model)

## Results

No results yet. Metrics will be added here only after the model is trained and evaluated on a documented dataset, with the split and method stated.

## Limitations

- Features are lexical only, so the detector cannot see page content, redirects or domain age.
- Lexical features alone can be fooled by clean-looking phishing URLs.

## License

Not set yet.
