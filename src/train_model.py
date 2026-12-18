"""Optional baseline model trainer for the bundled illustrative URL dataset.

The tiny demo dataset is only for testing the training pipeline. Replace it with
properly licensed, representative labelled data before evaluating a model.
"""
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = Path(__file__).resolve().parents[1]
data = pd.read_csv(ROOT / "data" / "demo_urls.csv")
X_train, X_test, y_train, y_test = train_test_split(
    data["url"].astype(str), data["label"].astype(int), test_size=0.33,
    random_state=42, stratify=data["label"],
)
model = Pipeline([
    ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=1)),
    ("classifier", RandomForestClassifier(n_estimators=150, random_state=42, class_weight="balanced")),
])
model.fit(X_train, y_train)
print(classification_report(y_test, model.predict(X_test), zero_division=0))
(ROOT / "models").mkdir(exist_ok=True)
joblib.dump(model, ROOT / "models" / "url_model.joblib")
print("Saved demo model to models/url_model.joblib")
print("Reminder: metrics from this tiny illustrative dataset are not meaningful evidence of real-world performance.")
