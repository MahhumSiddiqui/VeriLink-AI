"""
Assistant module: the VeriLink AI safety assistant (language model with guardrails).
One JSON endpoint used by the slide-out chat panel on every page.
"""

from flask import Blueprint

bp = Blueprint("assistant", __name__)

from app.assistant import routes  # noqa: E402,F401  (registers the routes on bp)
