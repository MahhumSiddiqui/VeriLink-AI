"""
VeriLink AI: sign-in forms. Every form carries a hidden CSRF token (SR-11) and has length limits
(SR-14). Field names are unique across the Settings page, so labels stay correct for screen readers.
Password rules are checked in the routes, because they need the user's name and email.
"""

from flask_wtf import FlaskForm
from wtforms import BooleanField, EmailField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Length

from app.security.passwords import MAX_LENGTH

PASSWORD_LIMIT = Length(max=MAX_LENGTH * 2)  # final check after Unicode normalisation in passwords.py


class SignInForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), PASSWORD_LIMIT])
    submit = SubmitField("Sign in")


class SignUpForm(FlaskForm):
    name = StringField("Full name", validators=[DataRequired(), Length(max=80)])
    email = EmailField("Email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), PASSWORD_LIMIT])
    website = StringField("Leave this field empty")  # honeypot: hidden from people, bots fill it in
    submit = SubmitField("Create account")


class TwoFactorForm(FlaskForm):
    code = StringField("6-digit code or recovery code", validators=[DataRequired(), Length(max=20)])
    submit = SubmitField("Verify")


class EmailOnlyForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Length(max=254)])
    submit = SubmitField("Send link")


class ResetPasswordForm(FlaskForm):
    password = PasswordField("New password", validators=[DataRequired(), PASSWORD_LIMIT])
    submit = SubmitField("Save new password")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), PASSWORD_LIMIT])
    new_password = PasswordField("New password", validators=[DataRequired(), PASSWORD_LIMIT])
    submit = SubmitField("Change password")


class TwoFactorSetupForm(FlaskForm):
    setup_code = StringField("6-digit code from the app", validators=[DataRequired(), Length(max=10)])
    setup_password = PasswordField("Your password", validators=[DataRequired(), PASSWORD_LIMIT])
    submit = SubmitField("Turn on 2FA")


class TwoFactorDisableForm(FlaskForm):
    disable_password = PasswordField("Your password", validators=[DataRequired(), PASSWORD_LIMIT])
    disable_code = StringField("6-digit code or recovery code", validators=[DataRequired(), Length(max=20)])
    submit = SubmitField("Turn off 2FA")


class RecoveryCodesForm(FlaskForm):
    codes_password = PasswordField("Your password", validators=[DataRequired(), PASSWORD_LIMIT])
    submit = SubmitField("Create new recovery codes")


class SignOutEverywhereForm(FlaskForm):
    submit = SubmitField("Log out of all devices")


class SignOutForm(FlaskForm):
    submit = SubmitField("Sign out")


class DeleteAccountForm(FlaskForm):
    delete_password = PasswordField("Your password", validators=[DataRequired(), PASSWORD_LIMIT])
    delete_confirm = BooleanField("I understand this permanently deletes my account and all my data",
                                  validators=[DataRequired()])
    submit = SubmitField("Delete my account")
