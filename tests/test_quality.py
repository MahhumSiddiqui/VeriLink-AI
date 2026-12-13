"""
Quality gates (Step 11). The model card is committed to Git with the model, so CI can check on every
change that the model shipped with the website still meets the requirements. A worse or oversized
model, or one trained with different library versions, fails the build instead of reaching users.

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import json
import re
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
CARD = json.loads((PROJECT / "ml" / "models" / "model_card.json").read_text(encoding="utf-8"))


def pinned_versions() -> dict:
    text = (PROJECT / "requirements.txt").read_text(encoding="utf-8")
    return {name.lower(): version for name, version in re.findall(r"^([A-Za-z0-9_.-]+)==([^\s#]+)", text, re.M)}


def test_model_meets_the_quality_targets():                   # NFR-08
    overall = CARD["test_metrics"]["overall"]
    assert overall["roc_auc"] >= 0.90
    assert CARD["test_bands"]["legitimate"]["Fake"] <= 0.03    # "Fake" wrongly given to at most 3% of real sites


def test_model_fits_the_small_server():                         # NFR-07
    assert CARD["file_size_mb"] <= 50


def test_model_card_can_be_trusted_by_the_loader():             # SR-24
    assert re.fullmatch(r"[0-9a-f]{64}", CARD["sha256"])
    assert CARD["file"].endswith(".joblib") and "/" not in CARD["file"] and "\\" not in CARD["file"]
    low, high = CARD["thresholds"]["suspicious_from"], CARD["thresholds"]["fake_from"]
    assert 0 < low < high < 1


def test_model_was_trained_with_the_same_library_versions_the_website_uses():
    pins = pinned_versions()
    for library in ("scikit-learn", "numpy", "pandas"):
        assert CARD["environment"][library] == pins[library], library   # train-serve consistency
