"""Main module: public pages (home, privacy and terms) and the health check."""

from flask import Blueprint

bp = Blueprint("main", __name__)

from app.main import routes  # noqa: E402,F401  (registers the routes on bp)
