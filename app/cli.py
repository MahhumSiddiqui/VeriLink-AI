"""
VeriLink AI: server-only commands.

    flask create-admin

Admins can only be created here, on the server or laptop, never through the website
(spec: "admin created only from the server"). The password is typed hidden and never shown,
the same password rules apply, and the admin must turn on 2FA at their first sign-in.
"""

from __future__ import annotations

import click
from flask.cli import with_appcontext

from app.auth import service
from app.security.audit import log_event
from app.security.passwords import password_problems


@click.command("create-admin")
@with_appcontext
@click.option("--name", prompt="Admin name")
@click.option("--email", prompt="Admin email")
def create_admin(name: str, email: str) -> None:
    """Create an administrator account (2FA is required at first sign-in)."""
    clean_name, clean_email = service.clean_name(name), service.normalize_email(email)
    if clean_name is None or clean_email is None:
        raise click.ClickException("Please give a valid name and email.")
    if service.find_user(clean_email) is not None:
        raise click.ClickException("An account with this email already exists.")
    password = click.prompt("Password (hidden, at least 15 characters)", hide_input=True, confirmation_prompt=True)
    problems = password_problems(password, email=clean_email, name=clean_name)
    if problems:
        raise click.ClickException(" ".join(problems))
    admin = service.create_user(clean_name, clean_email, password, role="admin", verified=True)
    log_event("admin_created", admin, {"via": "command line"})
    click.echo(f"Admin account created for {clean_email}. Sign in and set up 2FA (required for admins).")
