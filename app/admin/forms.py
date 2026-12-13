"""VeriLink AI: admin forms. Each carries a CSRF token and has server-side length limits (SR-11, SR-14)."""

from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, SubmitField
from wtforms.fields import SelectChoice
from wtforms.validators import DataRequired, Length

LIST_CHOICES = [SelectChoice("block", "Blocklist (always Fake)"), SelectChoice("allow", "Allowlist (always Safe)")]


class ActionForm(FlaskForm):
    """A button-only form (deactivate, unlock, remove...). Its job is to carry the CSRF token."""
    submit = SubmitField("Confirm")


class ReviewReportForm(FlaskForm):
    list_action = SelectField("When approving, also", default="none", choices=[
        SelectChoice("none", "leave the lists unchanged"),
        SelectChoice("block", "add the site to the blocklist"),
        SelectChoice("allow", "add the site to the allowlist"),
    ])
    approve = SubmitField("Approve")
    reject = SubmitField("Reject")


class DomainForm(FlaskForm):
    domain = StringField("Domain or link", validators=[DataRequired(message="Enter a domain."), Length(max=255)])
    list_type = SelectField("List", choices=LIST_CHOICES, validators=[DataRequired()])
    reason = StringField("Reason", validators=[DataRequired(message="Give a reason."), Length(max=300)])
    submit = SubmitField("Add to list")
