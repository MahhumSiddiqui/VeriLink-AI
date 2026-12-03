"""
Scanner module: check a link, show the result, dashboard, history, CSV export and
"report a wrong result". Uses ml/features.py and the trained model (checked by SHA-256).
"""

from flask import Blueprint

bp = Blueprint("scanner", __name__)

from app.scanner import routes  # noqa: E402,F401  (registers the routes on bp)
