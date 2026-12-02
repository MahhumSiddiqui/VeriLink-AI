"""
Scanner module: check a link, show the result, history and reports.
Routes are added in Step 7 (they use ml/features.py and the trained model).
"""

from flask import Blueprint

bp = Blueprint("scanner", __name__)
