# Dataset guide

The repository includes `data/demo_urls.csv`, a very small illustrative dataset used only to show the optional model-training pipeline.

## Expected CSV schema

| Column | Type | Meaning |
|---|---|---|
| `url` | string | URL text to classify |
| `label` | integer | `1` = phishing, `0` = legitimate |

To use a real dataset, confirm its licence and provenance, preserve the expected column names or adapt `src/train_model.py`, inspect class balance, deduplicate records, and split data in a way that prevents near-duplicate domains leaking across train and test sets. Evaluate precision, recall, F1, PR-AUC, and false-positive rates; do not rely on accuracy alone.

The original `phishstorm_dataset.csv` mentioned in earlier project notes was not available when this repository bundle was assembled. It has not been recreated or substituted under that name.
