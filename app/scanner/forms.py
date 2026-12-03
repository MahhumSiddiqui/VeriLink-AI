"""VeriLink AI: scanner forms (CSRF token on each, server-side length limits: SR-11, SR-14)."""

from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, SubmitField, TextAreaField
from wtforms.fields import SelectChoice
from wtforms.validators import DataRequired, Length

from ml.features import MAX_URL_LENGTH

VERDICT_CHOICES = [SelectChoice("safe", "Safe"), SelectChoice("suspicious", "Suspicious"), SelectChoice("fake", "Fake")]


class ScanForm(FlaskForm):
    url = StringField("Link to check", validators=[DataRequired(message="Please paste a link."),
                                                   Length(max=MAX_URL_LENGTH)])
    submit = SubmitField("Check link")


class ReportForm(FlaskForm):
    suggested_label = SelectField("The right result is", choices=VERDICT_CHOICES, validators=[DataRequired()])
    comment = TextAreaField("Why? (optional)", validators=[Length(max=500)])
    submit = SubmitField("Send report")


class DeleteScanForm(FlaskForm):
    submit = SubmitField("Delete this scan")
