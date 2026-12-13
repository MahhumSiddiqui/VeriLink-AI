"""
VeriLink AI: the assistant's endpoint (FR-23 to FR-27).

POST /assistant/chat   JSON {"message": "...", "history": [...], "scan": "<scan public id or null>"}
- Signed-in users only; CSRF token in the X-CSRFToken header; 10 messages a minute and
  20 a day per user, plus a site-wide daily budget.
- Every field is checked for type and length before use (SR-14).
- A scan can only be explained by its owner (same ownership rule as the result page).
"""

from __future__ import annotations

from flask import jsonify, request
from flask_login import current_user
from sqlalchemy import select

from app.assistant import bp
from app.assistant.guard import MAX_MESSAGE_CHARS
from app.assistant.service import LimitReached, answer
from app.extensions import db, limiter
from app.models import Scan

MAX_HISTORY_ITEMS = 20


def _user_key() -> str:
    return f"user:{current_user.id}" if current_user.is_authenticated else f"ip:{request.remote_addr}"


def _error(message: str, status: int):
    return jsonify(error=message), status


def _valid_history(raw) -> list[dict] | None:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_HISTORY_ITEMS:
        return None
    history = []
    for turn in raw:
        if (not isinstance(turn, dict) or turn.get("role") not in ("user", "assistant")
                or not isinstance(turn.get("content"), str) or len(turn["content"]) > 3000):
            return None  # "system" or any other role is never accepted from the browser
        history.append({"role": turn["role"], "content": turn["content"]})
    return history


@bp.post("/assistant/chat")
@limiter.limit("10 per minute", key_func=_user_key)
def chat():
    if not current_user.is_authenticated:
        return _error("Please sign in to use the assistant.", 401)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error("Send the question as JSON.", 400)
    message = data.get("message")
    if not isinstance(message, str) or not message.strip():
        return _error("Please type a question.", 400)
    if len(message) > MAX_MESSAGE_CHARS:
        return _error(f"Questions can be up to {MAX_MESSAGE_CHARS:,} characters.", 400)
    history = _valid_history(data.get("history"))
    if history is None:
        return _error("The conversation could not be read. Please reload the page.", 400)

    scan = None
    scan_id = data.get("scan")
    if scan_id is not None:
        if not isinstance(scan_id, str) or len(scan_id) > 64:
            return _error("Unknown scan.", 404)
        scan = db.session.scalar(select(Scan).where(Scan.public_id == scan_id))
        if scan is None or scan.user_id != current_user.id:
            return _error("Unknown scan.", 404)  # IDOR protection: not yours = does not exist

    try:
        result = answer(current_user._get_current_object(), message, history, scan)
    except LimitReached as limit:
        return _error(limit.message, 429)
    return jsonify(reply=result.reply, source=result.source, remaining=result.remaining)
