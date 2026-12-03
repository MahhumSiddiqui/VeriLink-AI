"""
VeriLink AI: loading the trained model safely (SR-24, OWASP ML Security Top 10).

The model file is a Python "pickle" (joblib). Loading a pickle can run code, so a swapped or
tampered file could take over the server. Before loading, the file's SHA-256 fingerprint is
compared with the one recorded in model_card.json at training time (and kept in Git).
Any mismatch, a missing file or a strange file name means the model is NOT loaded and the
scanner refuses to work (fail securely) instead of trusting an unknown file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import joblib
from flask import current_app
from sqlalchemy import select, update

from app.extensions import db
from app.models import ModelVersion

_CACHE_KEY = "verilink_model"


class ModelUnavailable(RuntimeError):
    """The model could not be loaded safely."""


@dataclass(frozen=True)
class LoadedModel:
    estimator: object
    version: str
    algorithm: str
    sha256: str
    suspicious_from: int     # risk score where "Suspicious" starts (from the model card)
    fake_from: int           # risk score where "Fake" starts
    importance: dict         # permutation importance per feature, used to rank reasons
    version_id: int | None   # row in the model_versions table


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _load(models_dir: Path) -> LoadedModel:
    card_path = models_dir / "model_card.json"
    if not card_path.is_file():
        raise ModelUnavailable("model_card.json not found")
    card = json.loads(card_path.read_text(encoding="utf-8"))

    file_name = str(card.get("file", ""))
    if not file_name or Path(file_name).name != file_name or not file_name.endswith(".joblib"):
        raise ModelUnavailable("model card names an unexpected file")  # stops "../../" tricks
    model_path = models_dir / file_name
    if not model_path.is_file():
        raise ModelUnavailable(f"model file {file_name} not found")

    expected = str(card.get("sha256", ""))
    actual = file_sha256(model_path)
    if len(expected) != 64 or not hmac.compare_digest(actual, expected):
        raise ModelUnavailable("model file fingerprint does not match the model card")

    # Reviewed for Bandit: the file's SHA-256 was verified against the trusted model card just above.
    estimator = joblib.load(model_path)  # nosec B301
    thresholds = card["thresholds"]
    return LoadedModel(
        estimator=estimator,
        version=str(card.get("version", "unknown")),
        algorithm=str(card.get("algorithm", "unknown")),
        sha256=actual,
        suspicious_from=round(float(thresholds["suspicious_from"]) * 100),
        fake_from=round(float(thresholds["fake_from"]) * 100),
        importance={k: float(v) for k, v in card.get("feature_importance", {}).items()},
        version_id=_register(card, actual),
    )


def _register(card: dict, sha256: str) -> int:
    """Record the model in the model_versions table (shown on the admin dashboard in Step 9)."""
    row = db.session.scalar(select(ModelVersion).where(ModelVersion.sha256 == sha256))
    if row is None:
        version = str(card.get("version", "unknown"))
        if db.session.scalar(select(ModelVersion).where(ModelVersion.version == version)) is not None:
            version = f"{version}-{sha256[:8]}"  # same version number, different file: keep both apart
        trained_at = None
        try:
            trained_at = datetime.strptime(card.get("trained_at", ""), "%Y-%m-%d %H:%M UTC")
        except ValueError:
            pass
        metrics = {"test": card.get("test_metrics", {}), "thresholds": card.get("thresholds", {}),
                   "cross_dataset": card.get("cross_dataset", {})}
        row = ModelVersion(version=version, algorithm=str(card.get("algorithm", "unknown")),
                           metrics=json.dumps(metrics), sha256=sha256, trained_at=trained_at)
        db.session.add(row)
        db.session.flush()
    db.session.execute(update(ModelVersion).where(ModelVersion.id != row.id).values(is_active=False))
    row.is_active = True
    db.session.commit()
    return row.id


def get_model() -> LoadedModel:
    """The model is loaded once per server process and then reused for every scan."""
    cached = current_app.extensions.get(_CACHE_KEY)
    if cached is not None:
        return cached
    models_dir = Path(current_app.config["MODEL_DIR"])
    try:
        model = _load(models_dir)
    except ModelUnavailable as problem:
        current_app.logger.critical("Scanner disabled: %s", problem)
        raise
    except Exception as problem:  # a broken or incompatible file must also fail safely
        current_app.logger.critical("Scanner disabled: model could not be loaded (%s)", problem.__class__.__name__)
        raise ModelUnavailable("model could not be loaded") from problem
    current_app.extensions[_CACHE_KEY] = model
    current_app.logger.info("Model %s loaded (sha256 %s...)", model.version, model.sha256[:12])
    return model
