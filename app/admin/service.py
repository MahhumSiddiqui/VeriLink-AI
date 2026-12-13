"""
VeriLink AI: numbers and changes behind the admin pages (FR-28 to FR-32).

All database access goes through SQLAlchemy (parameterised queries, no SQL injection).
Search text is matched literally: % and _ typed by an admin are not wildcards.
"""

from __future__ import annotations

import json
from datetime import date, datetime, time, timedelta
from pathlib import Path

from flask import current_app
from sqlalchemy import func, select

from app.assistant.llm_client import PROVIDERS
from app.extensions import db
from app.models import AssistantUsage, DomainList, ModelVersion, Report, Scan, User, utcnow

VERDICTS = ("safe", "suspicious", "fake")
DECIDERS = ("model", "allowlist", "blocklist")
METRIC_NAMES = {"accuracy": "Accuracy", "precision": "Precision", "recall": "Recall (phishing caught)",
                "f1": "F1 score", "roc_auc": "ROC AUC", "false_positive_rate": "False positive rate"}


def like_pattern(text: str) -> str:
    """Turn search text into a LIKE pattern that matches it literally (escape character: backslash)."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _count(statement) -> int:
    return db.session.scalar(statement) or 0


# ------------------------------------------------------------------ site statistics
def site_stats() -> dict:
    now = utcnow()
    week_ago = now - timedelta(days=7)
    by_verdict = dict(db.session.execute(select(Scan.verdict, func.count(Scan.id)).group_by(Scan.verdict)).all())
    by_decider = dict(db.session.execute(select(Scan.decided_by, func.count(Scan.id)).group_by(Scan.decided_by)).all())
    lists = dict(db.session.execute(select(DomainList.list_type, func.count(DomainList.id))
                                    .group_by(DomainList.list_type)).all())
    return {
        "users": _count(select(func.count(User.id))),
        "active_users": _count(select(func.count(User.id)).where(User.active.is_(True))),
        "new_users": _count(select(func.count(User.id)).where(User.created_at >= week_ago)),
        "locked_users": _count(select(func.count(User.id)).where(User.locked_until > now)),
        "scans": sum(by_verdict.values()),
        "scans_week": _count(select(func.count(Scan.id)).where(Scan.created_at >= week_ago)),
        "verdicts": {v: by_verdict.get(v, 0) for v in VERDICTS},
        "deciders": {d: by_decider.get(d, 0) for d in DECIDERS},
        "pending_reports": _count(select(func.count(Report.id)).where(Report.status == "pending")),
        "allowlist": lists.get("allow", 0),
        "blocklist": lists.get("block", 0),
    }


def scans_per_day(days: int = 14) -> list[dict]:
    """Saved scans per day for the chart, oldest first, including days with no scans."""
    first = utcnow().date() - timedelta(days=days - 1)
    rows = db.session.execute(
        select(func.date(Scan.created_at), func.count(Scan.id))
        .where(Scan.created_at >= datetime.combine(first, time.min)).group_by(func.date(Scan.created_at))
    ).all()
    counts = {str(day): total for day, total in rows}
    result = []
    for offset in range(days):
        day = first + timedelta(days=offset)
        result.append({"day": day, "count": counts.get(day.isoformat(), 0)})
    return result


# ------------------------------------------------------------------ assistant usage
def assistant_usage(days: int = 7) -> dict:
    config = current_app.config
    today = utcnow().date()
    first = today - timedelta(days=days - 1)
    rows = dict((day, (messages or 0, blocked or 0)) for day, messages, blocked in db.session.execute(
        select(AssistantUsage.day, func.sum(AssistantUsage.message_count), func.sum(AssistantUsage.blocked_count))
        .where(AssistantUsage.day >= first).group_by(AssistantUsage.day)
    ).all())
    week = [{"day": first + timedelta(days=i), "messages": rows.get(first + timedelta(days=i), (0, 0))[0],
             "blocked": rows.get(first + timedelta(days=i), (0, 0))[1]} for i in range(days)]
    provider = config.get("AI_PROVIDER", "")
    return {
        "today": week[-1]["messages"],
        "blocked_today": week[-1]["blocked"],
        "users_today": _count(select(func.count(AssistantUsage.id)).where(AssistantUsage.day == today,
                                                                          AssistantUsage.message_count > 0)),
        "week": week,
        "site_limit": config.get("ASSISTANT_SITE_DAILY_LIMIT", 0),
        "user_limit": config.get("ASSISTANT_DAILY_LIMIT", 0),
        "provider": PROVIDERS.get(provider, {}).get("name", provider or "none"),
        "configured": bool(config.get("AI_API_KEY")),   # only whether a key is set, never the key
    }


# ------------------------------------------------------------------ model performance
def _number(value) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def read_model_card() -> dict | None:
    """The model card is plain JSON kept in Git next to the model. Reading it never loads the model file."""
    path = Path(current_app.config["MODEL_DIR"]) / "model_card.json"
    try:
        card = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return card if isinstance(card, dict) else None


def model_overview() -> dict | None:
    card = read_model_card()
    if card is None:
        return None
    tests = card.get("test_metrics") if isinstance(card.get("test_metrics"), dict) else {}
    overall = tests.get("overall") if isinstance(tests.get("overall"), dict) else tests
    overall_values = {key: _number(overall.get(key)) for key in METRIC_NAMES}
    by_dataset = {name: values for name, values in tests.items()
                  if name != "overall" and isinstance(values, dict)}

    # Confusion matrix as shares of each real class, from recall and the false positive rate
    # (both measured on the held-out test set at the 50% cut-off).
    recall, fpr = _number(overall.get("recall")), _number(overall.get("false_positive_rate"))
    matrix = None
    if recall is not None and fpr is not None:
        matrix = {"caught": recall, "missed": 1 - recall, "false_alarm": fpr, "passed": 1 - fpr}

    thresholds = card.get("thresholds") if isinstance(card.get("thresholds"), dict) else {}
    low, high = _number(thresholds.get("suspicious_from")), _number(thresholds.get("fake_from"))
    bands = card.get("test_bands") if isinstance(card.get("test_bands"), dict) else None
    data = card.get("data") if isinstance(card.get("data"), dict) else {}
    return {
        "version": str(card.get("version", "unknown")),
        "algorithm": str(card.get("algorithm", "unknown")),
        "trained_at": str(card.get("trained_at", "")),
        "sha256": str(card.get("sha256", ""))[:12],
        "rows": data.get("final_rows"),
        "suspicious_from": round(low * 100) if low is not None else None,
        "fake_from": round(high * 100) if high is not None else None,
        "overall": overall_values,
        "by_dataset": by_dataset,
        "metric_names": METRIC_NAMES,
        "matrix": matrix,
        "bands": bands,
    }


def model_versions() -> list[dict]:
    """Every model the server has loaded (recorded by scanner/model_store.py), newest first."""
    versions = []
    for row in db.session.scalars(select(ModelVersion).order_by(ModelVersion.id.desc())):
        try:
            tests = json.loads(row.metrics or "{}").get("test", {})
        except (ValueError, AttributeError):
            tests = {}
        overall = tests.get("overall", tests) if isinstance(tests, dict) else {}
        versions.append({"version": row.version, "algorithm": row.algorithm, "trained_at": row.trained_at,
                         "sha256": row.sha256[:12], "active": row.is_active,
                         "f1": _number(overall.get("f1")) if isinstance(overall, dict) else None})
    return versions


# ------------------------------------------------------------------ allow/block lists
def put_on_list(host: str, list_type: str, reason: str, admin: User) -> str:
    """Add a site to a list, or move it to the other list. Returns 'added', 'moved' or 'unchanged'."""
    entry = db.session.scalar(select(DomainList).where(DomainList.domain == host))
    if entry is None:
        db.session.add(DomainList(domain=host, list_type=list_type, reason=reason, added_by=admin.id))
        return "added"
    if entry.list_type == list_type:
        return "unchanged"
    entry.list_type, entry.reason, entry.added_by, entry.created_at = list_type, reason, admin.id, utcnow()
    return "moved"


def parse_day(text: str | None) -> date | None:
    try:
        return date.fromisoformat((text or "").strip()) if text else None
    except ValueError:
        return None
