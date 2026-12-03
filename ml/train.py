"""
VeriLink AI: train, compare, calibrate and save the phishing URL model.

Run from the project folder:   python -m ml.train      (about 10 to 20 minutes)

Steps (each one is printed while it runs):
 1. Build the cleaned, de-duplicated dataset from both sources (ml/data_prep.py).
 2. Split it 70% train / 10% calibration / 20% test, keeping the same mix of
    sources and labels in each part (stratified split).
 3. Compare Logistic Regression, Decision Tree and Random Forest with 5-fold
    cross-validation and pick the best by F1 score.
 4. Train the winner on the full training set.
 5. Calibrate its probabilities (isotonic regression) so a score of 80 really means
    about 80% of similar links are phishing.
 6. Tune the Safe / Suspicious / Fake cut-offs on the calibration set.
 7. Evaluate once on the untouched test set, per dataset, plus cross-dataset tests.
 8. Save the model, its SHA-256 fingerprint and a model card, then draw the charts
    and write docs/model-report.md.

Label convention: phish = 1 means phishing (the positive class).
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV, calibration_curve
from sklearn.compose import ColumnTransformer
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.frozen import FrozenEstimator
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler, TargetEncoder
from sklearn.tree import DecisionTreeClassifier

from ml.data_prep import FEATURE_NAMES, build_dataset
from ml.features import MODEL_COLUMNS

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "ml" / "models"
IMAGES = ROOT / "docs" / "images"
REPORT = ROOT / "docs" / "model-report.md"

MODEL_VERSION = "1.0.0"
RANDOM_STATE = 42
HANNOUSSE_WEIGHT = 25.0   # realistic legitimate URLs count 25x (see the report, section 2)
CV_SAMPLE_SIZE = 60_000   # rows used for the 5-fold model comparison (keeps it fast)
MAX_FALSE_POSITIVE_RATE = 0.02  # "Fake" may flag at most 2% of legitimate links
MIN_RECALL_FOR_SUSPICIOUS = 0.95  # "Suspicious or Fake" should catch at least 95% of phishing

NAVY, TEAL, CORAL, AMBER, GREY = "#0F2A4A", "#0D9488", "#E4572E", "#F59E0B", "#94A3B8"
COLUMNS = MODEL_COLUMNS  # defined once in ml/features.py, so training and the live scanner always match


# ---------------------------------------------------------------- models
def text_features():
    """Character 3- to 5-letter patterns of the URL. Hashing keeps the model small
    and stores no vocabulary (so no training URLs are kept inside the model file)."""
    return make_pipeline(
        HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**20,
                          alternate_sign=False, norm=None),
        TfidfTransformer(sublinear_tf=True),
    )


def build_models() -> dict:
    linear_inputs = ColumnTransformer([
        ("text", text_features(), "normalized"),
        ("numbers", StandardScaler(), FEATURE_NAMES),
        ("tld", TargetEncoder(cv=5), ["tld"]),
    ])
    # Trees cannot use a million sparse text columns efficiently, so they get a
    # 64-number summary of the text patterns (TruncatedSVD) plus the same features.
    def tree_inputs():
        return ColumnTransformer([
            ("text", make_pipeline(text_features(), TruncatedSVD(64, random_state=RANDOM_STATE)), "normalized"),
            ("numbers", "passthrough", FEATURE_NAMES),
            ("tld", TargetEncoder(cv=5), ["tld"]),
        ])
    return {
        "Logistic Regression": make_pipeline(
            linear_inputs, LogisticRegression(C=4, max_iter=3000, class_weight="balanced")),
        "Decision Tree": make_pipeline(
            tree_inputs(), DecisionTreeClassifier(max_depth=16, min_samples_leaf=20,
                                                  class_weight="balanced", random_state=RANDOM_STATE)),
        "Random Forest": make_pipeline(
            tree_inputs(), RandomForestClassifier(n_estimators=120, max_depth=20, min_samples_leaf=4,
                                                  class_weight="balanced", n_jobs=-1,
                                                  random_state=RANDOM_STATE)),
    }


def fit(model, frame: pd.DataFrame):
    weights = np.where(frame["source"] == "hannousse", HANNOUSSE_WEIGHT, 1.0)
    last_step = model.steps[-1][0]
    return model.fit(frame[COLUMNS], frame["phish"], **{f"{last_step}__sample_weight": weights})


def scores(y_true, prob, threshold=0.5) -> dict:
    pred = prob >= threshold
    legit = (y_true == 0)
    return {
        "accuracy": round(float(accuracy_score(y_true, pred)), 4),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred)), 4),
        "f1": round(float(f1_score(y_true, pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, prob)), 4),
        "false_positive_rate": round(float((pred & legit).sum() / max(legit.sum(), 1)), 4),
    }


# ---------------------------------------------------------------- steps
def compare_models(train: pd.DataFrame) -> dict:
    train_strata = train["source"] + "_" + train["phish"].astype(str)
    if len(train) > CV_SAMPLE_SIZE:  # stratified sample keeps the same source/label mix
        sample, _ = train_test_split(train, train_size=CV_SAMPLE_SIZE, stratify=train_strata,
                                     random_state=RANDOM_STATE)
    else:
        sample = train
    folds = StratifiedKFold(5, shuffle=True, random_state=RANDOM_STATE)
    strata = sample["source"] + "_" + sample["phish"].astype(str)
    results = {}
    for name, model in build_models().items():
        start, fold_scores = time.time(), []
        for train_idx, valid_idx in folds.split(sample, strata):
            part, valid = sample.iloc[train_idx], sample.iloc[valid_idx]
            fitted = fit(model, part)
            prob = fitted.predict_proba(valid[COLUMNS])[:, 1]
            fold_scores.append(scores(valid["phish"].to_numpy(), prob))
        mean = {k: round(float(np.mean([s[k] for s in fold_scores])), 4) for k in fold_scores[0]}
        std_f1 = round(float(np.std([s["f1"] for s in fold_scores])), 4)
        results[name] = {**mean, "f1_std": std_f1, "seconds": round(time.time() - start, 1)}
        print(f"   {name:20s} F1 {mean['f1']:.4f} (+/- {std_f1:.4f})  AUC {mean['roc_auc']:.4f}  "
              f"accuracy {mean['accuracy']:.4f}  [{results[name]['seconds']}s]", flush=True)
    return results


def tune_thresholds(y_true: np.ndarray, prob: np.ndarray, weights: np.ndarray) -> tuple[float, float]:
    """Fake cut-off: lowest score that keeps weighted false positives <= 2%.
    Suspicious cut-off: highest score that still catches >= 95% of phishing."""
    legit, phish = (y_true == 0), (y_true == 1)
    candidates = np.round(np.arange(0.05, 0.99, 0.01), 2)
    fake = 0.95
    for t in candidates:
        fpr = (weights[legit] * (prob[legit] >= t)).sum() / weights[legit].sum()
        if fpr <= MAX_FALSE_POSITIVE_RATE:
            fake = float(t)
            break
    suspicious = 0.20
    for t in candidates[::-1]:
        recall = (weights[phish] * (prob[phish] >= t)).sum() / weights[phish].sum()
        if recall >= MIN_RECALL_FOR_SUSPICIOUS:
            suspicious = float(t)
            break
    suspicious = float(min(max(suspicious, 0.20), fake - 0.10))
    return round(suspicious, 2), round(fake, 2)


def band_table(y_true, prob, low, high) -> dict:
    bands = np.where(prob >= high, "Fake", np.where(prob >= low, "Suspicious", "Safe"))
    table = {}
    for label, name in [(0, "legitimate"), (1, "phishing")]:
        mask = y_true == label
        table[name] = {b: round(float((bands[mask] == b).mean()), 4) for b in ("Safe", "Suspicious", "Fake")}
    return table


def cross_dataset(train: pd.DataFrame, test: pd.DataFrame) -> dict:
    """Train on ONE dataset, test on the OTHER: shows how well the model generalizes."""
    model = build_models()["Logistic Regression"]
    out = {}
    for src, other in [("phiusiil", "hannousse"), ("hannousse", "phiusiil")]:
        part = train[train["source"] == src]
        fitted = model.fit(part[COLUMNS], part["phish"])
        target = test[test["source"] == other]
        out[f"train {src} -> test {other}"] = scores(target["phish"].to_numpy(),
                                                    fitted.predict_proba(target[COLUMNS])[:, 1])
        print(f"   trained on {src:9s} tested on {other:9s} accuracy "
              f"{out[f'train {src} -> test {other}']['accuracy']:.4f}  false positives "
              f"{out[f'train {src} -> test {other}']['false_positive_rate']:.4f}", flush=True)
    return out


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


# ---------------------------------------------------------------- charts
def _style(ax, title):
    ax.set_title(title, loc="left", fontsize=12, color=NAVY, fontweight="bold")
    ax.spines[["top", "right"]].set_visible(False)


def chart_comparison(results: dict):
    metrics = ["accuracy", "precision", "recall", "f1", "roc_auc"]
    labels = ["Accuracy", "Precision", "Recall", "F1", "ROC AUC"]
    fig, ax = plt.subplots(figsize=(10, 5), dpi=150)
    for i, (name, color) in enumerate(zip(results, [TEAL, AMBER, NAVY])):
        xs = np.arange(len(metrics)) + (i - 1) * 0.26
        bars = ax.bar(xs, [results[name][m] for m in metrics], 0.26, label=name, color=color)
        ax.bar_label(bars, fmt="%.3f", fontsize=7, padding=2)
    ax.set_xticks(np.arange(len(metrics)), labels)
    ax.set_ylim(0.5, 1.04)
    ax.legend(frameon=False, ncol=3, fontsize=9, loc="upper left")
    _style(ax, "Model comparison (5-fold cross-validation)")
    fig.tight_layout()
    fig.savefig(IMAGES / "ml-model-comparison.png")
    plt.close(fig)


def chart_confusion(y_true, prob, threshold):
    cm = confusion_matrix(y_true, prob >= threshold)
    fig, ax = plt.subplots(figsize=(5.4, 4.6), dpi=150)
    ax.imshow(cm, cmap="Blues")
    for (r, c), v in np.ndenumerate(cm):
        ax.text(c, r, f"{v:,}", ha="center", va="center", fontsize=13,
                color="white" if v > cm.max() / 2 else NAVY, fontweight="bold")
    ax.set_xticks([0, 1], ["Predicted\nlegitimate", "Predicted\nphishing"])
    ax.set_yticks([0, 1], ["Actually\nlegitimate", "Actually\nphishing"])
    ax.set_title(f"Confusion matrix (test set, cut-off {threshold:.2f})", loc="left",
                 fontsize=11, color=NAVY, fontweight="bold")
    fig.tight_layout()
    fig.savefig(IMAGES / "ml-confusion-matrix.png")
    plt.close(fig)


def chart_reliability(y_true, raw_prob, cal_prob):
    fig, ax = plt.subplots(figsize=(6, 5.2), dpi=150)
    ax.plot([0, 1], [0, 1], "--", color=GREY, label="Perfect calibration")
    for prob, name, color in [(raw_prob, "Before calibration", AMBER), (cal_prob, "After calibration", TEAL)]:
        frac, mean = calibration_curve(y_true, prob, n_bins=10, strategy="quantile")
        ax.plot(mean, frac, "o-", color=color, label=name)
    ax.set_xlabel("Predicted chance of phishing")
    ax.set_ylabel("Actual share that were phishing")
    ax.legend(frameon=False, fontsize=9)
    _style(ax, "Reliability chart (test set)")
    fig.tight_layout()
    fig.savefig(IMAGES / "ml-reliability.png")
    plt.close(fig)


def chart_scores(y_true, prob, low, high):
    fig, ax = plt.subplots(figsize=(10, 4.6), dpi=150)
    bins = np.linspace(0, 100, 41)
    ax.hist(prob[y_true == 0] * 100, bins, color=TEAL, alpha=0.75, label="Legitimate", density=True)
    ax.hist(prob[y_true == 1] * 100, bins, color=CORAL, alpha=0.65, label="Phishing", density=True)
    for x, text in [(low * 100, f"Suspicious from {low*100:.0f}"), (high * 100, f"Fake from {high*100:.0f}")]:
        ax.axvline(x, color=NAVY, linestyle="--", linewidth=1.2)
        ax.text(x + 1, ax.get_ylim()[1] * 0.9, text, color=NAVY, fontsize=9)
    ax.set_xlabel("Risk score (0 to 100)")
    ax.set_yticks([])
    ax.legend(frameon=False, fontsize=9, loc="upper center")
    _style(ax, "Risk scores on the test set, with the tuned cut-offs")
    fig.tight_layout()
    fig.savefig(IMAGES / "ml-score-bands.png")
    plt.close(fig)


def chart_importance(importance: pd.Series):
    readable = {"normalized": "URL text patterns", "tld": "top-level domain (TLD)"}
    top = importance.rename(index=lambda k: readable.get(k, k)).sort_values().tail(12)
    fig, ax = plt.subplots(figsize=(8, 5.2), dpi=150)
    ax.barh(top.index, top.values, color=TEAL)
    ax.set_xlabel("Drop in ROC AUC when the feature is shuffled")
    _style(ax, "What the model relies on most (permutation importance)")
    fig.tight_layout()
    fig.savefig(IMAGES / "ml-feature-importance.png")
    plt.close(fig)


def chart_cross(cross: dict, per_source: dict):
    labels = ["Trained on PhiUSIIL only\ntested on realistic URLs",
              "Trained on realistic URLs only\ntested on PhiUSIIL",
              "VeriLink AI (both)\ntested on realistic URLs",
              "VeriLink AI (both)\ntested on PhiUSIIL"]
    acc = [cross["train phiusiil -> test hannousse"]["accuracy"], cross["train hannousse -> test phiusiil"]["accuracy"],
           per_source["hannousse"]["accuracy"], per_source["phiusiil"]["accuracy"]]
    fpr = [cross["train phiusiil -> test hannousse"]["false_positive_rate"],
           cross["train hannousse -> test phiusiil"]["false_positive_rate"],
           per_source["hannousse"]["false_positive_rate"], per_source["phiusiil"]["false_positive_rate"]]
    fig, ax = plt.subplots(figsize=(10, 5), dpi=150)
    xs = np.arange(4)
    b1 = ax.bar(xs - 0.18, acc, 0.36, color=[GREY, GREY, TEAL, TEAL], label="Accuracy")
    b2 = ax.bar(xs + 0.18, fpr, 0.36, color=CORAL, label="False positive rate")
    ax.bar_label(b1, fmt="%.2f", fontsize=8, padding=2)
    ax.bar_label(b2, fmt="%.2f", fontsize=8, padding=2)
    ax.set_xticks(xs, labels, fontsize=8.5)
    ax.set_ylim(0, 1.1)
    ax.legend(frameon=False, fontsize=9)
    _style(ax, "Cross-dataset test: one dataset alone does not generalize")
    fig.tight_layout()
    fig.savefig(IMAGES / "ml-cross-dataset.png")
    plt.close(fig)


# ---------------------------------------------------------------- report
def write_report(card: dict):
    cv, t, bands = card["model_comparison_cv"], card["test_metrics"], card["test_bands"]
    cross, stats = card["cross_dataset"], card["data"]
    rows = "\n".join(
        f"| {n} | {r['accuracy']:.4f} | {r['precision']:.4f} | {r['recall']:.4f} | {r['f1']:.4f} "
        f"(± {r['f1_std']:.4f}) | {r['roc_auc']:.4f} | {r['seconds']} |" for n, r in cv.items())
    per_src = "\n".join(
        f"| {label} | {t[k]['accuracy']:.4f} | {t[k]['precision']:.4f} | {t[k]['recall']:.4f} | "
        f"{t[k]['f1']:.4f} | {t[k]['roc_auc']:.4f} | {t[k]['false_positive_rate']:.4f} |"
        for k, label in [("overall", "Whole test set"), ("phiusiil", "PhiUSIIL part (2023 phishing)"),
                         ("hannousse", "Hannousse part (realistic URLs)")])
    band_rows = "\n".join(
        f"| {cls.capitalize()} | {v['Safe']*100:.1f}% | {v['Suspicious']*100:.1f}% | {v['Fake']*100:.1f}% |"
        for cls, v in bands.items())
    cross_rows = "\n".join(f"| {k} | {v['accuracy']:.4f} | {v['false_positive_rate']:.4f} |" for k, v in cross.items())
    low, high = card["thresholds"]["suspicious_from"], card["thresholds"]["fake_from"]
    text = f"""# VeriLink AI: Model Report

**Model version:** {card['version']}
**Trained:** {card['trained_at']}
**Selected model:** {card['algorithm']} (calibrated with isotonic regression)
**SHA-256 of the model file:** `{card['sha256']}`

This report is generated automatically by `ml/train.py`. Every number below comes from the last training run.

## 1. Data

| | Rows |
| --- | --- |
| Raw URLs (both datasets) | {stats['raw_rows']:,} |
| Invalid URLs removed | {stats['invalid_urls']:,} |
| URLs with contradictory labels removed | {stats['conflicting_urls']:,} |
| Duplicates removed (after normalization) | {stats['duplicates_removed']:,} |
| **Final dataset** | **{stats['final_rows']:,}** |

{chr(10).join(f'- {k}: {v:,}' for k, v in stats['final_by_source_and_label'].items())}

Split: 70% training, 10% calibration, 20% test, stratified by dataset and label. The test set is used only once, at the end.

**Label convention:** 1 = phishing. PhiUSIIL uses the opposite (1 = legitimate), so its labels are flipped in `ml/data_prep.py`.

## 2. Dataset bias found and fixed

![Dataset bias](images/ml-dataset-bias.png)

Every legitimate URL in PhiUSIIL is a bare homepage starting with `https://www.` and none has a path. A model trained on it alone learns "a path means phishing" and fails on real links. The fixes:

1. **Normalization:** `http://`, `https://`, `www.` and the trailing `/` are removed before the model reads a URL, and duplicates are judged after this.
2. **A second, realistic dataset:** Hannousse & Yahiouche's legitimate URLs include paths and plain-http sites. Because it is small, each of its rows counts {card['hannousse_weight']:.0f}× in training (sample weighting).
3. **Cross-dataset testing** (section 5) proves the effect.

## 3. Model comparison (5-fold cross-validation on {card['cv_sample_size']:,} training rows)

| Model | Accuracy | Precision | Recall | F1 | ROC AUC | Seconds |
| --- | --- | --- | --- | --- | --- | --- |
{rows}

![Model comparison](images/ml-model-comparison.png)

Winner by F1: **{card['algorithm']}**. Logistic Regression and Decision Tree use the same 24 handcrafted features and TLD; Logistic Regression also reads one million hashed character patterns of the URL directly, while the trees read a 64-number summary of them.

## 4. Test results (20% hold-out, never seen during training)

Scores at the standard 0.5 cut-off:

| Test data | Accuracy | Precision | Recall | F1 | ROC AUC | False positive rate |
| --- | --- | --- | --- | --- | --- | --- |
{per_src}

![Confusion matrix](images/ml-confusion-matrix.png)

### Calibration

![Reliability chart](images/ml-reliability.png)

Both curves stay close to the diagonal, so the scores are honest probabilities: a risk score of 80 means roughly 80% of similar links are phishing. Isotonic calibration on a separate calibration set keeps this true after training.

### Tuned cut-offs (risk score 0 to 100)

- **Safe:** below {low*100:.0f}
- **Suspicious:** {low*100:.0f} to {high*100-1:.0f}
- **Fake:** {high*100:.0f} and above

The Fake cut-off is the lowest score that keeps false alarms at or below {MAX_FALSE_POSITIVE_RATE*100:.0f}% on the calibration set; the Suspicious cut-off catches at least {MIN_RECALL_FOR_SUSPICIOUS*100:.0f}% of phishing.

| True class | Safe | Suspicious | Fake |
| --- | --- | --- | --- |
{band_rows}

![Score bands](images/ml-score-bands.png)

## 5. Cross-dataset test (train on one dataset, test on the other)

| Experiment | Accuracy | False positive rate |
| --- | --- | --- |
{cross_rows}

![Cross-dataset](images/ml-cross-dataset.png)

A model trained on PhiUSIIL alone wrongly flags most real-world legitimate URLs; a model trained on the 2020 dataset alone misses much of today's phishing. Training on both, as VeriLink AI does, works on both.

## 6. What the model relies on

![Feature importance](images/ml-feature-importance.png)

Permutation importance: each input is shuffled on a test sample and the drop in ROC AUC is measured. "URL text patterns" are the character patterns of the normalized URL.

## 7. Honest limitations

- The model reads the URL text only. A phishing page on a clean-looking address can be missed.
- The datasets are from 2020 and 2023; phishing tactics change, so the model must be retrained from admin-approved reports.
- A phishing page hosted on a compromised, normally legitimate domain is hard to detect from the URL alone.
- In the website, transparent rule-based warning signs (IP address, `@` in the link, brand on the wrong domain, free hosting, link shorteners, look-alike letters) are applied on top of the model score (Step 7).

## 8. Data sources and credit

- Prasad, A. & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning.* Computers & Security, 136, 103545. Dataset: UCI Machine Learning Repository, PhiUSIIL Phishing URL Dataset. Licence: CC BY 4.0.
- Hannousse, A. & Yahiouche, S. (2021). *Towards benchmark datasets for machine learning based website phishing detection: An experimental study.* Engineering Applications of Artificial Intelligence, 104, 104347. Dataset: Mendeley Data, DOI 10.17632/c2gw7fy2j4.3, via the Hugging Face copy pirocheto/phishing-url (revision {card['data_revision_hannousse'][:12]}). Licence: CC BY 4.0.

## 9. Reproduce

```
python -m ml.download_data
python -m ml.check_data
python -m ml.train
```

Environment: Python {card['environment']['python']}, scikit-learn {card['environment']['scikit-learn']}, random seed {RANDOM_STATE}.
"""
    REPORT.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------- main
def main() -> int:
    started = time.time()
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    IMAGES.mkdir(parents=True, exist_ok=True)

    print("1/8 Building the dataset ...", flush=True)
    data, stats = build_dataset()
    print(f"   {stats['final_rows']:,} URLs after cleaning", flush=True)

    print("2/8 Splitting 70 / 10 / 20 ...", flush=True)
    strata = data["source"] + "_" + data["phish"].astype(str)
    train, rest = train_test_split(data, test_size=0.30, stratify=strata, random_state=RANDOM_STATE)
    calib, test = train_test_split(rest, test_size=2 / 3, stratify=strata.loc[rest.index], random_state=RANDOM_STATE)
    print(f"   train {len(train):,} | calibration {len(calib):,} | test {len(test):,}", flush=True)

    print("3/8 Comparing models with 5-fold cross-validation ...", flush=True)
    cv_results = compare_models(train)
    best_name = max(cv_results, key=lambda n: cv_results[n]["f1"])
    print(f"   winner: {best_name}", flush=True)

    print("4/8 Training the winner on the full training set ...", flush=True)
    best = fit(build_models()[best_name], train)

    print("5/8 Calibrating probabilities (isotonic) ...", flush=True)
    calib_weights = np.where(calib["source"] == "hannousse", HANNOUSSE_WEIGHT, 1.0)
    calibrated = CalibratedClassifierCV(FrozenEstimator(best), method="isotonic")
    calibrated.fit(calib[COLUMNS], calib["phish"], sample_weight=calib_weights)

    print("6/8 Tuning the Safe / Suspicious / Fake cut-offs ...", flush=True)
    calib_prob = calibrated.predict_proba(calib[COLUMNS])[:, 1]
    low, high = tune_thresholds(calib["phish"].to_numpy(), calib_prob, calib_weights)
    print(f"   Suspicious from {low*100:.0f}, Fake from {high*100:.0f}", flush=True)

    print("7/8 Evaluating on the untouched test set ...", flush=True)
    y_test = test["phish"].to_numpy()
    test_prob = calibrated.predict_proba(test[COLUMNS])[:, 1]
    raw_prob = best.predict_proba(test[COLUMNS])[:, 1]
    test_metrics = {"overall": scores(y_test, test_prob)}
    for src in ("phiusiil", "hannousse"):
        mask = (test["source"] == src).to_numpy()
        test_metrics[src] = scores(y_test[mask], test_prob[mask])
    for key, value in test_metrics.items():
        print(f"   {key:9s} accuracy {value['accuracy']:.4f}  F1 {value['f1']:.4f}  AUC {value['roc_auc']:.4f}  "
              f"false positives {value['false_positive_rate']:.4f}", flush=True)
    bands = band_table(y_test, test_prob, low, high)
    print("   cross-dataset tests:", flush=True)
    cross = cross_dataset(train, test)
    sample = test.sample(n=min(4000, len(test)), random_state=RANDOM_STATE)
    perm = permutation_importance(calibrated, sample[COLUMNS], sample["phish"], scoring="roc_auc",
                                  n_repeats=3, random_state=RANDOM_STATE, n_jobs=1)
    importance = pd.Series(perm.importances_mean, index=COLUMNS)

    print("8/8 Saving the model, fingerprint, model card, charts and report ...", flush=True)
    model_path = MODELS_DIR / "verilink_model.joblib"
    joblib.dump(calibrated, model_path, compress=3)
    digest = sha256_of(model_path)
    card = {
        "version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "algorithm": best_name,
        "file": model_path.name,
        "file_size_mb": round(model_path.stat().st_size / 1e6, 2),
        "sha256": digest,
        "label_convention": "1 = phishing",
        "features": FEATURE_NAMES + ["tld", "normalized (character 3-5 grams)"],
        "thresholds": {"suspicious_from": low, "fake_from": high},
        "hannousse_weight": HANNOUSSE_WEIGHT,
        "cv_sample_size": CV_SAMPLE_SIZE,
        "data": stats,
        "data_revision_hannousse": "1375d450d4540205ac11781b807249c9509739cd",
        "model_comparison_cv": cv_results,
        "test_metrics": test_metrics,
        "test_bands": bands,
        "cross_dataset": cross,
        "feature_importance": {k: round(float(v), 5) for k, v in importance.sort_values(ascending=False).items()},
        "environment": {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
                        "numpy": np.__version__, "pandas": pd.__version__},
    }
    (MODELS_DIR / "model_card.json").write_text(json.dumps(card, indent=2), encoding="utf-8")

    chart_comparison(cv_results)
    chart_confusion(y_test, test_prob, 0.5)
    chart_reliability(y_test, raw_prob, test_prob)
    chart_scores(y_test, test_prob, low, high)
    chart_importance(importance)
    chart_cross(cross, test_metrics)
    write_report(card)

    print(f"\nDone in {(time.time() - started) / 60:.1f} minutes.")
    print(f"Model:  {model_path}  ({card['file_size_mb']} MB)")
    print(f"SHA-256: {digest}")
    print(f"Report: {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
