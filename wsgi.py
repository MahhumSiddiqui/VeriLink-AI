"""
VeriLink AI: entry point.
- Laptop:  flask run          (uses .flaskenv -> FLASK_APP=wsgi:app)
- Server:  gunicorn wsgi:app  (Step 12)
"""

from app import create_app

app = create_app()
