from flask import redirect, render_template, url_for
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db, limiter
from app.main import bp

POLICY_UPDATED = "December 13, 2026"


@bp.get("/")
def index():
    from app.scanner.forms import ScanForm
    return render_template("main/index.html", form=ScanForm(formdata=None))


@bp.get("/privacy")
def privacy():
    """Privacy Policy and Terms of Use, as two sections of one page (FR-34)."""
    return render_template("main/privacy.html", updated=POLICY_UPDATED)


@bp.get("/terms")
def terms():
    return redirect(url_for("main.privacy", _anchor="terms"))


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
