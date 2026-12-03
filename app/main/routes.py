from flask import render_template
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db, limiter
from app.main import bp


@bp.get("/")
def index():
    from app.scanner.forms import ScanForm
    return render_template("main/index.html", form=ScanForm(formdata=None))


@bp.get("/health")
@limiter.exempt
def health():
    """Used by the server and CI/CD to check the app is running. Reveals no details."""
    try:
        db.session.execute(text("SELECT 1"))
    except SQLAlchemyError:
        db.session.rollback()
        return {"status": "unavailable"}, 503
    return {"status": "ok"}
