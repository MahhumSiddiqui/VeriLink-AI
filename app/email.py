"""
VeriLink AI: sending emails (verification, password reset, security alerts).

- Live server: sent through Brevo's SMTP relay over an encrypted connection (STARTTLS).
- Laptop without email settings: the email is shown in the terminal instead of being sent,
  so every flow can be tested without an email account.
- Tests: emails are collected in a list, never sent.
- Links use APP_BASE_URL from the settings, never the request's Host header (stops
  "host header injection", where an attacker makes reset links point to their own site).
"""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from flask import current_app, render_template, url_for


def external_url(endpoint: str, **values) -> str:
    return current_app.config["APP_BASE_URL"] + url_for(endpoint, **values)


def send_email(to: str, subject: str, template: str, **context) -> bool:
    config = current_app.config
    message = EmailMessage()
    message["Subject"] = f"VeriLink AI: {subject}"
    message["From"] = config.get("MAIL_DEFAULT_SENDER") or "VeriLink AI <no-reply@verilink.local>"
    message["To"] = to
    message.set_content(render_template(f"email/{template}.txt", **context))

    if config.get("TESTING"):
        current_app.extensions.setdefault("verilink_outbox", []).append(message)
        return True

    if not (config.get("MAIL_SERVER") and config.get("MAIL_USERNAME") and config.get("MAIL_PASSWORD")):
        if config.get("APP_ENV") == "development":
            current_app.logger.warning(
                "\n----- EMAIL (development: shown here, not sent) -----\nTo: %s\nSubject: %s\n\n%s"
                "-----------------------------------------------------",
                to, message["Subject"], message.get_content(),
            )
            return True
        current_app.logger.error("Email is not configured; a message could not be sent")
        return False

    try:
        with smtplib.SMTP(config["MAIL_SERVER"], config["MAIL_PORT"], timeout=15) as smtp:
            smtp.starttls(context=ssl.create_default_context())  # encrypted, certificate checked
            smtp.login(config["MAIL_USERNAME"], config["MAIL_PASSWORD"])
            smtp.send_message(message)
        return True
    except (smtplib.SMTPException, OSError):
        current_app.logger.exception("Sending email failed")
        return False
