"""
VeriLink AI: admin pages (FR-28 to FR-32, SR-09, SR-23, SR-25).

- Every page is behind the deny-by-default admin check in app/admin/__init__.py.
- Every change is a POST with a CSRF token, and is written to the audit log with the admin,
  the target and the IP address (who did what, when: non-repudiation).
- Admin accounts cannot be deactivated from the website (including your own), so a stolen
  admin session can never lock the other admins out. Admins are managed on the server.
- User text (links, report comments) is shown escaped by the template engine, so a script hidden
  in a link can never run in the admin's browser (stored XSS, abuse case AC-06).
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, time, timedelta

from flask import Response, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from app.admin import bp, service
from app.admin.forms import ActionForm, DomainForm, ReviewReportForm
from app.auth.service import clear_failed_attempts
from app.extensions import db, limiter
from app.models import AssistantUsage, AuditLog, DomainList, Report, Scan, User, utcnow
from app.scanner.routes import csv_safe
from app.security.audit import log_event
from ml.features import InvalidURL, parse_url

PER_PAGE = 25
USER_FILTERS = ("active", "inactive", "locked", "admins")
REPORT_FILTERS = ("pending", "approved", "rejected", "all")


def _clean(text: str | None, limit: int) -> str:
    return " ".join((text or "").split())[:limit]


# ------------------------------------------------------------------ dashboard (FR-28)
@bp.get("/")
def dashboard():
    return render_template("admin/dashboard.html", active="dashboard", stats=service.site_stats(),
                           days=service.scans_per_day(), model=service.model_overview(),
                           versions=service.model_versions(), usage=service.assistant_usage())


# ------------------------------------------------------------------ users (FR-29)
def _target_user(public_id: str) -> User:
    user = db.session.scalar(select(User).where(User.public_id == public_id))
    if user is None:
        abort(404)
    return user


@bp.get("/users")
def users():
    query = _clean(request.args.get("q"), 100)
    status = request.args.get("status") if request.args.get("status") in USER_FILTERS else ""
    statement = select(User)
    if query:
        pattern = service.like_pattern(query)
        statement = statement.where(or_(User.email.ilike(pattern, escape="\\"), User.name.ilike(pattern, escape="\\")))
    if status == "active":
        statement = statement.where(User.active.is_(True))
    elif status == "inactive":
        statement = statement.where(User.active.is_(False))
    elif status == "locked":
        statement = statement.where(User.locked_until > utcnow())
    elif status == "admins":
        statement = statement.where(User.role == "admin")
    page = db.paginate(statement.order_by(User.created_at.desc(), User.id.desc()),
                       page=request.args.get("page", 1, type=int), per_page=PER_PAGE, max_per_page=PER_PAGE,
                       error_out=False)
    ids = [user.id for user in page.items]
    scan_counts = dict(db.session.execute(select(Scan.user_id, func.count(Scan.id))
                                          .where(Scan.user_id.in_(ids)).group_by(Scan.user_id)).all()) if ids else {}
    return render_template("admin/users.html", active="users", page=page, query=query, status=status,
                           scan_counts=scan_counts, now=utcnow())


@bp.get("/users/<public_id>")
def user_detail(public_id: str):
    user = _target_user(public_id)
    scans = db.session.scalars(select(Scan).where(Scan.user_id == user.id)
                               .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(10)).all()
    scan_total = db.session.scalar(select(func.count(Scan.id)).where(Scan.user_id == user.id)) or 0
    reports = db.session.execute(select(Report, Scan).join(Scan, Report.scan_id == Scan.id)
                                 .where(Report.user_id == user.id).order_by(Report.created_at.desc()).limit(10)).all()
    events = db.session.scalars(select(AuditLog).where(AuditLog.user_id == user.id)
                                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(20)).all()
    week_ago = utcnow().date() - timedelta(days=6)
    assistant = db.session.scalar(select(func.sum(AssistantUsage.message_count))
                                  .where(AssistantUsage.user_id == user.id, AssistantUsage.day >= week_ago)) or 0
    return render_template("admin/user_detail.html", active="users", user=user, scans=scans, scan_total=scan_total,
                           reports=reports, events=events, assistant=assistant, now=utcnow(),
                           action_form=ActionForm(formdata=None), details=_details)


def _user_action(public_id: str):
    user = _target_user(public_id)
    if not ActionForm().validate_on_submit():
        abort(400)  # missing or wrong CSRF token
    return user


@bp.post("/users/<public_id>/deactivate")
def deactivate_user(public_id: str):
    user = _user_action(public_id)
    if user.is_admin:
        flash("Admin accounts can only be changed on the server.", "error")
    elif not user.active:
        flash("This account is already deactivated.", "info")
    else:
        user.active = False
        user.rotate_session_token()  # signed out on every device at once
        db.session.commit()
        log_event("admin_user_deactivated", current_user, {"target": user.public_id, "email": user.email})
        flash(f"{user.email} was deactivated and signed out everywhere.", "success")
    return redirect(url_for("admin.user_detail", public_id=user.public_id))


@bp.post("/users/<public_id>/activate")
def activate_user(public_id: str):
    user = _user_action(public_id)
    if user.active:
        flash("This account is already active.", "info")
    else:
        user.active = True
        db.session.commit()
        log_event("admin_user_activated", current_user, {"target": user.public_id, "email": user.email})
        flash(f"{user.email} can sign in again.", "success")
    return redirect(url_for("admin.user_detail", public_id=user.public_id))


@bp.post("/users/<public_id>/unlock")
def unlock_user(public_id: str):
    user = _user_action(public_id)
    if user.locked_until is None and not user.failed_logins:
        flash("This account is not locked.", "info")
    else:
        clear_failed_attempts(user)
        db.session.commit()
        log_event("admin_user_unlocked", current_user, {"target": user.public_id, "email": user.email})
        flash(f"{user.email} was unlocked.", "success")
    return redirect(url_for("admin.user_detail", public_id=user.public_id))


# ------------------------------------------------------------------ scans and reports (FR-30)
@bp.get("/scans")
def scans():
    if request.args.get("tab") == "reports":
        return _reports_tab()
    query = _clean(request.args.get("q"), 200)
    verdict = request.args.get("verdict") if request.args.get("verdict") in service.VERDICTS else ""
    statement = select(Scan).options(selectinload(Scan.user))
    if query:
        pattern = service.like_pattern(query)
        statement = statement.where(or_(Scan.url.ilike(pattern, escape="\\"), Scan.domain.ilike(pattern, escape="\\")))
    if verdict:
        statement = statement.where(Scan.verdict == verdict)
    page = db.paginate(statement.order_by(Scan.created_at.desc(), Scan.id.desc()),
                       page=request.args.get("page", 1, type=int), per_page=PER_PAGE, max_per_page=PER_PAGE,
                       error_out=False)
    return render_template("admin/scans.html", active="scans", tab="scans", page=page, query=query, verdict=verdict)


def _reports_tab():
    status = request.args.get("status") if request.args.get("status") in REPORT_FILTERS else "pending"
    statement = (select(Report, Scan, User).join(Scan, Report.scan_id == Scan.id)
                 .join(User, Report.user_id == User.id))
    if status != "all":
        statement = statement.where(Report.status == status)
    order = Report.created_at.asc() if status == "pending" else Report.created_at.desc()  # oldest waiting first
    rows = db.session.execute(statement.order_by(order, Report.id).limit(201)).all()
    return render_template("admin/scans.html", active="scans", tab="reports", status=status, rows=rows[:200],
                           more=len(rows) > 200, review_form=ReviewReportForm(formdata=None))


@bp.post("/reports/<public_id>/review")
def review_report(public_id: str):
    report = db.session.scalar(select(Report).where(Report.public_id == public_id))
    if report is None:
        abort(404)
    form = ReviewReportForm()
    if not form.validate_on_submit() or not (form.approve.data or form.reject.data):
        abort(400)
    back = redirect(url_for("admin.scans", tab="reports"))
    if report.status != "pending":
        flash("This report was already reviewed.", "info")
        return back

    scan = db.session.get(Scan, report.scan_id)
    approve = bool(form.approve.data)
    report.status = "approved" if approve else "rejected"
    report.reviewed_by, report.reviewed_at = current_user.id, utcnow()
    details = {"report": report.public_id, "site": scan.domain, "suggested": report.suggested_label}
    message = "Report approved. It is kept for the next model retraining." if approve else "Report rejected."
    if approve and form.list_action.data in ("allow", "block"):
        # Only the exact website name from the link goes on the list (least privilege): approving
        # one report about "evil.blogspot.com" must never allow or block all of blogspot.com.
        try:
            host = parse_url(scan.url).host
        except InvalidURL:
            host = scan.domain
        outcome = service.put_on_list(host, form.list_action.data, f"Approved report {report.public_id}", current_user)
        details.update(list=form.list_action.data, host=host, list_change=outcome)
        message += {"added": f" {host} was added to the {form.list_action.data}list.",
                    "moved": f" {host} was moved to the {form.list_action.data}list.",
                    "unchanged": f" {host} was already on the {form.list_action.data}list."}[outcome]
    db.session.commit()
    log_event(f"admin_report_{report.status}", current_user, details)
    flash(message, "success")
    return back


@bp.get("/reports/export.csv")
@limiter.limit("10 per hour")
def export_reports():
    """Approved corrections for the next training run. Only admin-approved reports are ever
    exported, so attackers cannot poison the model with fake reports (SR-25)."""
    rows = db.session.execute(select(Report, Scan).join(Scan, Report.scan_id == Scan.id)
                              .where(Report.status == "approved").order_by(Report.reviewed_at)).all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["url", "label", "approved_at_utc", "report_id"])
    for report, scan in rows:
        writer.writerow([csv_safe(scan.url), csv_safe(report.suggested_label),
                         csv_safe(report.reviewed_at.strftime("%Y-%m-%d %H:%M") if report.reviewed_at else ""),
                         csv_safe(report.public_id)])
    log_event("admin_reports_exported", current_user, {"rows": len(rows)})
    return Response(buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="verilink-approved-reports.csv"'})


# ------------------------------------------------------------------ allow/block lists (FR-31)
@bp.get("/lists")
def lists():
    list_type = request.args.get("type") if request.args.get("type") in ("allow", "block") else ""
    query = _clean(request.args.get("q"), 100)
    statement = select(DomainList, User).outerjoin(User, DomainList.added_by == User.id)
    if list_type:
        statement = statement.where(DomainList.list_type == list_type)
    if query:
        statement = statement.where(DomainList.domain.ilike(service.like_pattern(query.lower()), escape="\\"))
    rows = db.session.execute(statement.order_by(DomainList.created_at.desc(), DomainList.id.desc()).limit(501)).all()
    return render_template("admin/lists.html", active="lists", rows=rows[:500], more=len(rows) > 500,
                           list_type=list_type, query=query, form=DomainForm(formdata=None),
                           action_form=ActionForm(formdata=None))


@bp.post("/lists/add")
def add_to_list():
    form = DomainForm()
    back = redirect(url_for("admin.lists"))
    if not form.validate_on_submit():
        if form.csrf_token.errors:
            abort(400)
        for errors in form.errors.values():
            for error in errors:
                flash(error, "error")
        return back
    try:
        parsed = parse_url(form.domain.data)
    except InvalidURL as problem:
        flash(str(problem), "error")
        return back
    host = parsed.host
    if not parsed.is_ip and "." not in host:
        flash("Enter a full domain such as example.com.", "error")
        return back
    existing = db.session.scalar(select(DomainList).where(DomainList.domain == host))
    if existing is not None:
        flash(f"{host} is already on the {existing.list_type}list. Remove it first to change it.", "error")
        return back
    reason = _clean(form.reason.data, 300)
    db.session.add(DomainList(domain=host, list_type=form.list_type.data, reason=reason, added_by=current_user.id))
    db.session.commit()
    log_event("admin_list_added", current_user, {"site": host, "list": form.list_type.data, "reason": reason})
    flash(f"{host} was added to the {form.list_type.data}list.", "success")
    return back


@bp.post("/lists/<int:entry_id>/remove")
def remove_from_list(entry_id: int):
    entry = db.session.get(DomainList, entry_id)
    if entry is None:
        abort(404)
    if not ActionForm().validate_on_submit():
        abort(400)
    site, list_type = entry.domain, entry.list_type
    db.session.delete(entry)
    db.session.commit()
    log_event("admin_list_removed", current_user, {"site": site, "list": list_type})
    flash(f"{site} was removed from the {list_type}list.", "success")
    return redirect(url_for("admin.lists"))


# ------------------------------------------------------------------ audit log (FR-32)
def _details(raw: str | None) -> str:
    """Audit details as short readable text (they never contain secrets: see security/audit.py)."""
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return ""
    if not isinstance(data, dict):
        return ""
    return "; ".join(f"{key}: {value}" for key, value in data.items())


@bp.get("/audit")
def audit():
    user_query = _clean(request.args.get("user"), 100)
    actions = db.session.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)).all()
    action = request.args.get("action") if request.args.get("action") in actions else ""
    day_from = service.parse_day(request.args.get("from"))
    day_to = service.parse_day(request.args.get("to"))
    bad_date = bool((request.args.get("from") and not day_from) or (request.args.get("to") and not day_to))

    statement = select(AuditLog)
    if user_query:
        statement = statement.join(User, AuditLog.user_id == User.id).where(
            User.email.ilike(service.like_pattern(user_query), escape="\\"))
    if action:
        statement = statement.where(AuditLog.action == action)
    if day_from:
        statement = statement.where(AuditLog.created_at >= datetime.combine(day_from, time.min))
    if day_to:
        statement = statement.where(AuditLog.created_at < datetime.combine(day_to + timedelta(days=1), time.min))
    page = db.paginate(statement.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()),
                       page=request.args.get("page", 1, type=int), per_page=50, max_per_page=50, error_out=False)
    ids = {entry.user_id for entry in page.items if entry.user_id}
    emails = dict(db.session.execute(select(User.id, User.email).where(User.id.in_(ids))).all()) if ids else {}
    filters = {"user": user_query or None, "action": action or None,
               "from": day_from.isoformat() if day_from else None, "to": day_to.isoformat() if day_to else None}
    return render_template("admin/audit.html", active="audit", page=page, actions=actions, action=action,
                           user_query=user_query, day_from=day_from, day_to=day_to, bad_date=bad_date,
                           emails=emails, details=_details, filters=filters)
