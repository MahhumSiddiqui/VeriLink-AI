"""
VeriLink AI: scanner pages (FR-01 to FR-09, FR-19, SR-10, SR-13).

- Guests can check 5 links per hour (per IP); signed-in users 60 per hour (per account).
- Guests' scans are NOT stored (privacy: minimum data). Signed-in users' scans go to History.
- Every saved scan is reached through its random public id AND an ownership check, so one user
  can never open, delete or report another user's scan (IDOR protection). Others get 404.
"""

from __future__ import annotations

import csv
import io
import json

from flask import Response, abort, flash, redirect, render_template, request, url_for
from flask_limiter.util import get_remote_address
from flask_login import current_user, login_required
from sqlalchemy import func, select

from app.extensions import db, limiter
from app.models import Report, Scan
from app.scanner import bp
from app.scanner.engine import ADVICE, InvalidURL, analyse
from app.scanner.forms import DeleteScanForm, ReportForm, ScanForm
from app.scanner.model_store import ModelUnavailable
from app.security.audit import log_event

VERDICTS = ("safe", "suspicious", "fake")
PER_PAGE = 20
CSV_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _scan_limit() -> str:
    return "60 per hour" if current_user.is_authenticated else "5 per hour"


def _scan_key() -> str:
    return f"user:{current_user.id}" if current_user.is_authenticated else f"ip:{get_remote_address()}"


def _owned_scan(public_id: str) -> Scan:
    scan = db.session.scalar(select(Scan).where(Scan.public_id == public_id))
    if scan is None or scan.user_id != current_user.id:
        abort(404)  # same answer for "does not exist" and "not yours": nothing is revealed
    return scan


def _scan_home(form: ScanForm, status: int = 200):
    if current_user.is_authenticated:
        return _dashboard_page(form), status
    return render_template("main/index.html", form=form), status


# ------------------------------------------------------------------ check a link
@bp.post("/scan")
@limiter.limit(_scan_limit, key_func=_scan_key)
def scan():
    form = ScanForm()
    if not form.validate_on_submit():
        return _scan_home(form, 400)
    try:
        result = analyse(form.url.data)
    except InvalidURL as problem:
        form.url.errors.append(str(problem))
        return _scan_home(form, 400)
    except ModelUnavailable:
        flash("The scanner is not available right now. Please try again later.", "error")
        return _scan_home(form, 503)

    if not current_user.is_authenticated:
        return render_template("scanner/result.html", result=result, reasons=result.reasons,
                               advice=ADVICE[result.verdict], saved=None)

    saved = Scan(user_id=current_user.id, url=result.url, domain=result.domain, verdict=result.verdict,
                 risk_score=result.risk_score, decided_by=result.decided_by, reasons=json.dumps(result.reasons),
                 model_version_id=result.model.version_id if result.model else None)
    db.session.add(saved)
    db.session.commit()
    return redirect(url_for("scanner.result", public_id=saved.public_id))  # Post/Redirect/Get


@bp.get("/scan/<public_id>")
@login_required
def result(public_id: str):
    saved = _owned_scan(public_id)
    return render_template("scanner/result.html", result=saved, saved=saved, advice=ADVICE[saved.verdict],
                           reasons=json.loads(saved.reasons or "[]"), report_form=ReportForm(formdata=None),
                           delete_form=DeleteScanForm(formdata=None),
                           pending_report=_pending_report(saved))


def _pending_report(saved: Scan) -> Report | None:
    return db.session.scalar(select(Report).where(Report.scan_id == saved.id, Report.user_id == current_user.id,
                                                  Report.status == "pending"))


@bp.post("/scan/<public_id>/delete")
@login_required
def delete_scan(public_id: str):
    saved = _owned_scan(public_id)
    if not DeleteScanForm().validate_on_submit():
        abort(400)
    db.session.delete(saved)
    db.session.commit()
    flash("The scan was deleted.", "success")
    return redirect(url_for("scanner.history"))


@bp.post("/scan/<public_id>/report")
@login_required
@limiter.limit("20 per hour")
def report(public_id: str):
    saved = _owned_scan(public_id)
    form = ReportForm()
    if not form.validate_on_submit():
        flash("Please choose a result and keep the comment under 500 characters.", "error")
    elif form.suggested_label.data == saved.verdict:
        flash("Choose a different result from the one VeriLink AI gave.", "error")
    elif _pending_report(saved) is not None:
        flash("You already reported this scan. An admin will review it.", "info")
    else:
        comment = " ".join((form.comment.data or "").split())[:500] or None
        db.session.add(Report(scan_id=saved.id, user_id=current_user.id,
                              suggested_label=form.suggested_label.data, comment=comment))
        db.session.commit()
        log_event("report_submitted", current_user, {"scan": saved.public_id, "suggested": form.suggested_label.data})
        flash("Thank you. An admin will review your report.", "success")
    return redirect(url_for("scanner.result", public_id=public_id))


# ------------------------------------------------------------------ dashboard
def _dashboard_page(form: ScanForm | None = None):
    counts = dict(db.session.execute(
        select(Scan.verdict, func.count(Scan.id)).where(Scan.user_id == current_user.id).group_by(Scan.verdict)
    ).all())
    latest = db.session.scalars(select(Scan).where(Scan.user_id == current_user.id)
                                .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(5)).all()
    stats = {verdict: counts.get(verdict, 0) for verdict in VERDICTS}
    return render_template("scanner/dashboard.html", form=form or ScanForm(formdata=None), stats=stats,
                           total=sum(stats.values()), latest=latest)


@bp.get("/dashboard")
@login_required
def dashboard():
    return _dashboard_page()


# ------------------------------------------------------------------ history
def _filtered_scans():
    query = (request.args.get("q") or "").strip()[:200]
    verdict = request.args.get("verdict") if request.args.get("verdict") in VERDICTS else ""
    statement = select(Scan).where(Scan.user_id == current_user.id)
    if query:
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")  # % and _ are searched literally
        statement = statement.where(Scan.url.ilike(f"%{escaped}%", escape="\\"))
    if verdict:
        statement = statement.where(Scan.verdict == verdict)
    return statement.order_by(Scan.created_at.desc(), Scan.id.desc()), query, verdict


@bp.get("/history")
@login_required
def history():
    if request.args.get("tab") == "reports":
        reports = db.session.execute(
            select(Report, Scan).join(Scan, Report.scan_id == Scan.id)
            .where(Report.user_id == current_user.id).order_by(Report.created_at.desc())
        ).all()
        return render_template("scanner/history.html", tab="reports", reports=reports)
    statement, query, verdict = _filtered_scans()
    page = db.paginate(statement, page=request.args.get("page", 1, type=int), per_page=PER_PAGE,
                       max_per_page=PER_PAGE, error_out=False)
    return render_template("scanner/history.html", tab="scans", page=page, query=query, verdict=verdict,
                           delete_form=DeleteScanForm(formdata=None))


def csv_safe(value) -> str:
    """Stop CSV formula injection: a cell starting with = + - @ would run as a formula in Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(CSV_FORMULA_START) else text


@bp.get("/history/export.csv")
@login_required
@limiter.limit("10 per hour")
def export_csv():
    statement, _, _ = _filtered_scans()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Checked at (UTC)", "Link", "Domain", "Verdict", "Risk score", "Decided by"])
    for saved in db.session.scalars(statement.limit(5000)):
        writer.writerow([csv_safe(saved.created_at.strftime("%Y-%m-%d %H:%M")), csv_safe(saved.url),
                         csv_safe(saved.domain), csv_safe(saved.verdict.title()), saved.risk_score,
                         csv_safe(saved.decided_by)])
    return Response(buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="verilink-scans.csv"'})
