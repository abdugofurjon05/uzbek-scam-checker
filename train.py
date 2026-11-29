"""Train the baseline scam classifier: TF-IDF features + Logistic Regression.

    python train.py

Reads every CSV file in data/ (columns: text,label,category,source), tests the
model on messages it has not seen, prints the results, and saves the final
model to models/baseline.joblib.
"""
from __future__ import annotations

import csv
import os
import sys
from pathlib import Path

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")  # before numpy loads, see scamcheck/__init__.py

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from scamcheck.checker import MODEL_PATH
from scamcheck.normalize import normalize

DATA_DIR = Path(__file__).resolve().parent / "data"
LABELS = {"normal": 0, "scam": 1}
ENOUGH_DATA = 300        # below this, the test numbers are only a rough guess
ENOUGH_REAL = 100        # with this many real messages, test on real ones only


def load_dataset() -> tuple[list[str], list[int], list[str]]:
    """Read all CSV files in data/. Returns parallel lists: texts, labels, sources."""
    texts, labels, sources = [], [], []
    seen: dict[str, int] = {}
    for path in sorted(DATA_DIR.glob("*.csv")):
        added = 0
        with path.open(encoding="utf-8-sig", newline="") as file:
            for line_no, row in enumerate(csv.DictReader(file), start=2):
                label = (row.get("label") or "").strip().lower()
                text = normalize(row.get("text") or "")
                if label not in LABELS or not text:
                    print(f"  {path.name}:{line_no} skipped (empty text, or label is not scam/normal)")
                    continue
                if text in seen:
                    if seen[text] != LABELS[label]:
                        print(f"  {path.name}:{line_no} same message has both labels, please fix: {text[:60]}")
                    continue
                seen[text] = LABELS[label]
                texts.append(text)
                labels.append(LABELS[label])
                sources.append((row.get("source") or "").strip().lower())
                added += 1
        print(f"Loaded {added} messages from {path.name}")
    return texts, labels, sources


def build_model() -> Pipeline:
    features = FeatureUnion([
        # Pieces of 2-5 letters: copes with spelling mistakes and Uzbek suffixes
        ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True)),
        # Whole words and word pairs: "kodni yuboring", "<num> soat"
        ("words", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True,
                                  token_pattern=r"<\w+>|\w+(?:'\w+)*")),
    ])
    # C=10 means weak regularization, which suits a small dataset. Tune it when the data grows.
    classifier = LogisticRegression(C=10.0, class_weight="balanced", max_iter=2000)
    return Pipeline([("features", features), ("classifier", classifier)])


def split_indices(labels: list[int], sources: list[str]) -> tuple[list[int], list[int], str]:
    """Pick test messages. Made-up (synthetic) messages are kept out of the test when possible."""
    real = [i for i, source in enumerate(sources) if source != "synthetic"]
    real_labels = [labels[i] for i in real]
    if len(real) >= ENOUGH_REAL and min(real_labels.count(0), real_labels.count(1)) >= 20:
        _, test = train_test_split(real, test_size=0.25, stratify=real_labels, random_state=42)
        test_set = set(test)
        train = [i for i in range(len(labels)) if i not in test_set]
        return train, test, "real messages only"
    train, test = train_test_split(list(range(len(labels))), test_size=0.25,
                                   stratify=labels, random_state=42)
    return train, test, "includes made-up messages, so real results will be worse"


def show_top_words(model: Pipeline, count: int = 12) -> None:
    """Print the words the model links most strongly with each label."""
    names = model.named_steps["features"].get_feature_names_out()
    weights = model.named_steps["classifier"].coef_[0]
    words = sorted(
        (weight, name.removeprefix("words__"))
        for name, weight in zip(names, weights)
        if name.startswith("words__")
    )
    print("\nWords that point to SCAM:  ", ", ".join(w for _, w in reversed(words[-count:])))
    print("Words that point to NORMAL:", ", ".join(w for _, w in words[:count]))


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")   # print Uzbek letters correctly on Windows
    texts, labels, sources = load_dataset()
    n_scam = sum(labels)
    print(f"\nTotal: {len(labels)} messages ({n_scam} scam, {len(labels) - n_scam} normal)")
    if min(n_scam, len(labels) - n_scam) < 10:
        sys.exit("Need at least 10 scam and 10 normal messages to train.")
    if len(labels) < ENOUGH_DATA:
        print(f"Note: fewer than {ENOUGH_DATA} messages, so the test numbers below are only a rough guess.")

    # 1) Train on most of the data, then test on messages the model has never seen
    train, test, note = split_indices(labels, sources)
    model = build_model().fit([texts[i] for i in train], [labels[i] for i in train])
    test_texts = [texts[i] for i in test]
    test_labels = [labels[i] for i in test]
    predicted = model.predict(test_texts)

    print(f"\n=== Test on {len(test)} unseen messages ({note}) ===")
    print(classification_report(test_labels, predicted, labels=[0, 1],
                                target_names=["normal", "scam"], zero_division=0))
    tn, fp, fn, tp = confusion_matrix(test_labels, predicted, labels=[0, 1]).ravel()
    print(f"Scams caught: {tp} of {tp + fn}")
    print(f"False alarms: {fp} of {fp + tn} normal messages were marked as scam")

    mistakes = [(t, y) for t, y, p in zip(test_texts, test_labels, predicted) if y != p]
    if mistakes:
        print("\nMistakes (study these, then add similar messages to the data):")
        for text, truth in mistakes[:10]:
            print(f"  [really {'scam' if truth else 'normal'}] {text[:100]}")

    # 2) Train the final model on ALL messages and save it
    final_model = build_model().fit(texts, labels)
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(final_model, MODEL_PATH)
    print(f"\nSaved model to {MODEL_PATH}")
    show_top_words(final_model)


if __name__ == "__main__":
    main()
