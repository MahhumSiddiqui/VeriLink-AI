"""
VeriLink AI: sign-in pages (FR-10 to FR-17, SR-01 to SR-08, SR-12).

Rules that apply on every page here:
- Messages never reveal whether an email has an account (SR-04).
- Every form needs a CSRF token; sensitive forms are rate-limited per IP address (SR-03).
- Every important event is written to the audit log, never with passwords, codes or tokens (SR-23).
"""

from __future__ import annotations

import time

from flask import abort, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required
from sqlalchemy import delete

from app import THEME_COOKIE, THEMES
from app.auth import bp
from app.auth import forms
from app.auth import service
from app.email import external_url, send_email
from app.extensions import db, limiter
from app.models import RecoveryCode, User, utcnow
from app.security import two_factor as totp
from app.security.audit import log_event
from app.security.passwords import burn_time, hash_password, needs_rehash, password_problems, verify_password
from app.security.sessions import end_session, safe_next, start_session
from app.security.tokens import find_valid_token, issue_token, use_token

GENERIC_SIGN_IN_ERROR = ("Incorrect email or password. After 5 wrong attempts, "
                         "the account is locked for 15 minutes.")
CHECK_EMAIL_MESSAGE = ("If the details are valid, we have sent an email to that address. "
                       "Open the link inside to continue. It may take a minute to arrive.")
PENDING_2FA, PENDING_2FA_AT, NEXT_PAGE, SETUP_SECRET = "_2fa_user", "_2fa_at", "_next", "_totp_setup"
PENDING_2FA_SECONDS = 300


# ------------------------------------------------------------------ sign in (FR-12)
@bp.route("/sign-in", methods=["GET", "POST"])
@limiter.limit("10 per minute; 60 per hour", methods=["POST"])
def sign_in():
    if current_user.is_authenticated:
        return redirect(url_for("scanner.dashboard"))
    form = forms.SignInForm()
    if form.validate_on_submit():
        email = service.normalize_email(form.email.data)
        user = service.find_user(email)
        password = form.password.data

        if user is None:
            burn_time(password)  # same work as a real check: timing reveals nothing
            log_event("login_failed", details={"reason": "unknown_email"})
        elif service.is_locked(user):
            burn_time(password)
            log_event("login_failed", user, {"reason": "locked"})
        elif not verify_password(user.password_hash, password):
            log_event("login_failed", user, {"reason": "wrong_password"})
            service.record_failed_attempt(user)
        elif not user.is_active:
            log_event("login_failed", user, {"reason": "deactivated"})
        elif not user.is_verified:
            log_event("login_failed", user, {"reason": "email_not_verified"})
            flash("Please confirm your email first. You can ask for a new link below.", "info")
            return redirect(url_for("auth.resend_verification"))
        else:
            service.clear_failed_attempts(user)
            if needs_rehash(user.password_hash):
                user.password_hash = hash_password(password)  # upgrade old hash settings silently
            db.session.commit()
            next_page = safe_next(request.args.get("next"))
            if user.totp_enabled:
                session.clear()
                session[PENDING_2FA], session[PENDING_2FA_AT] = user.id, time.time()
                if next_page:
                    session[NEXT_PAGE] = next_page
                return redirect(url_for("auth.two_factor"))
            return _finish_sign_in(user, next_page)

        flash(GENERIC_SIGN_IN_ERROR, "error")
    return render_template("auth/sign_in.html", form=form, signup_form=forms.SignUpForm(formdata=None), active="sign_in")


def _finish_sign_in(user, next_page: str | None):
    cookie_theme = request.cookies.get(THEME_COOKIE)
    if user.theme == "system" and cookie_theme in THEMES:
        user.theme = cookie_theme  # keep the theme the visitor already picked
    start_session(user)
    user.last_login_at = utcnow()
    db.session.commit()
    log_event("login_success", user)
    flash(f"Welcome back, {user.name}.", "success")
    return redirect(next_page or url_for("scanner.dashboard"))


@bp.route("/two-factor", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def two_factor():
    user_id, started = session.get(PENDING_2FA), session.get(PENDING_2FA_AT, 0)
    user = db.session.get(User, user_id) if user_id else None
    if user is None or not user.is_active or time.time() - started > PENDING_2FA_SECONDS:
        session.clear()
        flash("Please sign in again.", "info")
        return redirect(url_for("auth.sign_in"))

    form = forms.TwoFactorForm()
    if form.validate_on_submit():
        if service.is_locked(user):
            session.clear()
            flash(GENERIC_SIGN_IN_ERROR, "error")
            return redirect(url_for("auth.sign_in"))
        method = service.check_second_factor(user, form.code.data)
        if method is None:
            log_event("2fa_failed", user)
            if service.record_failed_attempt(user):
                session.clear()
                flash(GENERIC_SIGN_IN_ERROR, "error")
                return redirect(url_for("auth.sign_in"))
            flash("That code is not correct. Check the newest code in your app and try again.", "error")
        else:
            service.clear_failed_attempts(user)
            next_page = session.get(NEXT_PAGE)
            response = _finish_sign_in(user, next_page)
            if method == "recovery":
                left = service.remaining_recovery_codes(user)
                log_event("recovery_code_used", user, {"remaining": left})
                service.send_alert(user, "A recovery code was used to sign in")
                flash(f"You used a recovery code. {left} left. Create new ones in Settings if you are running low.", "info")
            return response
    return render_template("auth/two_factor.html", form=form)


# ------------------------------------------------------------------ create account (FR-10, FR-11, SR-08)
@bp.route("/sign-up", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def sign_up():
    if current_user.is_authenticated:
        return redirect(url_for("scanner.dashboard"))
    form = forms.SignUpForm()
    if form.validate_on_submit():
        if form.website.data:  # honeypot filled in: a bot. Pretend it worked, create nothing.
            log_event("signup_blocked", details={"reason": "honeypot"})
            return render_template("auth/message.html", title="Check your email", message=CHECK_EMAIL_MESSAGE)

        name, email = service.clean_name(form.name.data), service.normalize_email(form.email.data)
        problems = []
        if name is None:
            problems.append("Please enter your name (up to 80 characters).")
        if email is None:
            problems.append("Please enter a valid email address.")
        if not problems:
            problems = password_problems(form.password.data, email=email, name=name)
        if problems:
            for problem in problems:
                flash(problem, "error")
        else:
            existing = service.find_user(email)
            if existing is not None:
                # Same page and the same slow hashing work as a new sign-up (no enumeration);
                # the real owner gets a heads-up email instead.
                burn_time(form.password.data)
                send_email(existing.email, "Someone tried to sign up with your email", "exists",
                           name=existing.name, sign_in_link=external_url("auth.sign_in"),
                           reset_link=external_url("auth.forgot_password"))
                log_event("signup_existing_email", existing)
            else:
                user = service.create_user(name, email, form.password.data)
                _send_verification(user)
                log_event("signup", user)
            return render_template("auth/message.html", title="Check your email", message=CHECK_EMAIL_MESSAGE)
    return render_template("auth/sign_in.html", form=forms.SignInForm(formdata=None), signup_form=form, active="sign_up")


def _send_verification(user) -> None:
    token = issue_token(user, "verify_email")
    send_email(user.email, "Confirm your email", "verify", name=user.name,
               link=external_url("auth.verify_email", token=token))


@bp.get("/verify/<token>")
def verify_email(token: str):
    user = use_token(token, "verify_email")
    if user is None:
        flash("This link is not valid or has expired. Ask for a new one below.", "error")
        return redirect(url_for("auth.resend_verification"))
    user.is_verified = True
    db.session.commit()
    log_event("email_verified", user)
    flash("Your email is confirmed. You can sign in now.", "success")
    return redirect(url_for("auth.sign_in"))


@bp.route("/resend-verification", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def resend_verification():
    form = forms.EmailOnlyForm()
    if form.validate_on_submit():
        user = service.find_user(service.normalize_email(form.email.data))
        if user is not None and not user.is_verified and user.is_active:
            _send_verification(user)
        return render_template("auth/message.html", title="Check your email", message=CHECK_EMAIL_MESSAGE)
    return render_template("auth/email_form.html", form=form, title="Send a new confirmation link",
                           intro="Enter the email you signed up with. If it still needs confirming, we will send a new link.")


# ------------------------------------------------------------------ password reset (FR-14)
@bp.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def forgot_password():
    form = forms.EmailOnlyForm()
    if form.validate_on_submit():
        user = service.find_user(service.normalize_email(form.email.data))
        if user is not None and user.is_active:
            token = issue_token(user, "reset_password")
            send_email(user.email, "Reset your password", "reset", name=user.name,
                       link=external_url("auth.reset_password", token=token))
            log_event("password_reset_requested", user)
        return render_template("auth/message.html", title="Check your email", message=CHECK_EMAIL_MESSAGE)
    return render_template("auth/email_form.html", form=form, title="Reset your password",
                           intro="Enter your account's email. If it has an account, we will send a reset link that works once and expires in 30 minutes.")


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def reset_password(token: str):
    record = find_valid_token(token, "reset_password")
    if record is None:
        flash("This reset link is not valid or has expired. Please ask for a new one.", "error")
        return redirect(url_for("auth.forgot_password"))
    user = db.session.get(User, record.user_id)
    form = forms.ResetPasswordForm()
    if form.validate_on_submit():
        problems = password_problems(form.password.data, email=user.email, name=user.name)
        if problems:
            for problem in problems:
                flash(problem, "error")
        elif use_token(token, "reset_password") is not None:
            service.set_password(user, form.password.data)  # also signs out every device
            user.is_verified = True                         # the link proves they own the inbox
            db.session.commit()
            end_session()
            log_event("password_reset_completed", user)
            service.send_alert(user, "Your password was reset")
            flash("Your password was changed and all devices were signed out. Please sign in.", "success")
            return redirect(url_for("auth.sign_in"))
    return render_template("auth/reset_password.html", form=form)


# ------------------------------------------------------------------ sign out
@bp.post("/sign-out")
def sign_out():
    form = forms.SignOutForm()
    if form.validate_on_submit() and current_user.is_authenticated:
        log_event("logout", current_user)
    end_session()
    flash("You are signed out.", "info")
    return redirect(url_for("main.index"))


# ------------------------------------------------------------------ settings (security)
def _settings_page(**override_forms):
    page_forms = {
        "password_form": forms.ChangePasswordForm(formdata=None),
        "disable_form": forms.TwoFactorDisableForm(formdata=None),
        "codes_form": forms.RecoveryCodesForm(formdata=None),
        "everywhere_form": forms.SignOutEverywhereForm(formdata=None),
        "delete_form": forms.DeleteAccountForm(formdata=None),
    }
    page_forms.update(override_forms)
    return render_template("auth/settings.html", codes_left=service.remaining_recovery_codes(current_user), **page_forms)


def _confirm_password(password: str) -> bool:
    """Re-check the password before a sensitive change. Wrong guesses count toward the lockout."""
    if verify_password(current_user.password_hash, password):
        return True
    user = current_user._get_current_object()
    log_event("reauth_failed", user)
    if service.record_failed_attempt(user):
        end_session()
    flash("Your password was not correct.", "error")
    return False


@bp.get("/settings")
@login_required
def settings():
    return _settings_page()


@bp.post("/settings/password")
@login_required
@limiter.limit("10 per hour")
def change_password():
    form = forms.ChangePasswordForm()
    if not form.validate_on_submit():
        return _settings_page(password_form=form)
    if not _confirm_password(form.current_password.data):
        return redirect(url_for("auth.settings"))
    problems = password_problems(form.new_password.data, email=current_user.email, name=current_user.name)
    if verify_password(current_user.password_hash, form.new_password.data):
        problems.append("The new password must be different from the current one.")
    if problems:
        for problem in problems:
            flash(problem, "error")
        return _settings_page(password_form=form)
    user = current_user._get_current_object()
    service.set_password(user, form.new_password.data)  # new token: every OTHER device is signed out
    db.session.commit()
    start_session(user)                                  # this device stays signed in, with a fresh session
    log_event("password_changed", user)
    service.send_alert(user, "Your password was changed")
    flash("Password changed. All your other devices were signed out.", "success")
    return redirect(url_for("auth.settings"))


@bp.route("/settings/two-factor", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per minute", methods=["POST"])
def two_factor_setup():
    user = current_user._get_current_object()
    if user.totp_enabled:
        return redirect(url_for("auth.settings"))
    secret = totp.decrypt_secret(session.get(SETUP_SECRET))
    if secret is None or request.method == "GET":
        secret = totp.new_secret()
        session[SETUP_SECRET] = totp.encrypt_secret(secret)  # the session cookie only holds it encrypted
    form = forms.TwoFactorSetupForm()
    if form.validate_on_submit():
        if not _confirm_password(form.setup_password.data):
            return redirect(url_for("auth.two_factor_setup") if current_user.is_authenticated else url_for("auth.sign_in"))
        step = totp.verify_code(secret, form.setup_code.data, None)
        if step is None:
            flash("That code is not correct. Make sure the app shows VeriLink AI and use the newest code.", "error")
        else:
            user.totp_secret_enc = totp.encrypt_secret(secret)
            user.totp_enabled = True
            user.totp_last_step = step
            db.session.commit()
            session.pop(SETUP_SECRET, None)
            codes = service.replace_recovery_codes(user)
            log_event("2fa_enabled", user)
            service.send_alert(user, "Two-factor authentication was turned on")
            return render_template("auth/recovery_codes.html", codes=codes, first_time=True)
    uri = totp.provisioning_uri(secret, user.email)
    return render_template("auth/two_factor_setup.html", form=form, qr=totp.qr_code_data_uri(uri),
                           secret=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))


@bp.post("/settings/two-factor/disable")
@login_required
@limiter.limit("10 per hour")
def two_factor_disable():
    user = current_user._get_current_object()
    if user.is_admin:
        flash("Two-factor authentication is required for admins and cannot be turned off.", "error")
        return redirect(url_for("auth.settings"))
    form = forms.TwoFactorDisableForm()
    if not form.validate_on_submit() or not user.totp_enabled:
        return _settings_page(disable_form=form)
    if not _confirm_password(form.disable_password.data):
        return redirect(url_for("auth.settings"))
    if service.check_second_factor(user, form.disable_code.data) is None:
        flash("That code is not correct.", "error")
        return redirect(url_for("auth.settings"))
    user.totp_enabled, user.totp_secret_enc, user.totp_last_step = False, None, None
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    db.session.commit()
    log_event("2fa_disabled", user)
    service.send_alert(user, "Two-factor authentication was turned off")
    flash("Two-factor authentication is now off. We recommend turning it back on.", "info")
    return redirect(url_for("auth.settings"))


@bp.post("/settings/recovery-codes")
@login_required
@limiter.limit("10 per hour")
def recovery_codes():
    user = current_user._get_current_object()
    form = forms.RecoveryCodesForm()
    if not form.validate_on_submit() or not user.totp_enabled:
        return _settings_page(codes_form=form)
    if not _confirm_password(form.codes_password.data):
        return redirect(url_for("auth.settings"))
    codes = service.replace_recovery_codes(user)
    log_event("recovery_codes_replaced", user)
    service.send_alert(user, "New recovery codes were created (the old ones no longer work)")
    return render_template("auth/recovery_codes.html", codes=codes, first_time=False)


@bp.post("/settings/theme")
@login_required
@limiter.limit("30 per minute")
def save_theme():
    """Called by theme.js. JSON body {"theme": "..."}; the CSRF token comes in the X-CSRFToken header."""
    theme = (request.get_json(silent=True) or {}).get("theme")
    if theme not in THEMES:
        abort(400)
    current_user.theme = theme
    db.session.commit()
    return {"status": "ok"}


@bp.post("/settings/sign-out-everywhere")
@login_required
def sign_out_everywhere():
    form = forms.SignOutEverywhereForm()
    if not form.validate_on_submit():
        abort(400)
    user = current_user._get_current_object()
    user.rotate_session_token()  # every session cookie in the world now points to nothing
    db.session.commit()
    log_event("logout_all_devices", user)
    end_session()
    flash("You were signed out on all devices, including this one.", "success")
    return redirect(url_for("auth.sign_in"))


@bp.post("/settings/delete")
@login_required
@limiter.limit("5 per hour")
def delete_account():
    user = current_user._get_current_object()
    if user.is_admin:
        flash("Admin accounts can only be removed on the server.", "error")
        return redirect(url_for("auth.settings"))
    form = forms.DeleteAccountForm()
    if not form.validate_on_submit():
        return _settings_page(delete_form=form)
    if not _confirm_password(form.delete_password.data):
        return redirect(url_for("auth.settings"))
    log_event("account_deleted", user, {"account": user.public_id})
    db.session.delete(user)  # scans, reports, tokens, codes and usage rows are deleted with it (FR-17)
    db.session.commit()
    end_session()
    flash("Your account and all its data were permanently deleted.", "success")
    return redirect(url_for("main.index"))
