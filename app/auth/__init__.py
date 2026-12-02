"""
Auth module: create account, sign in, 2FA, email verification, password reset, sign out.
Routes are added in Step 6. The blueprint is registered now so the app structure is final.
"""

from flask import Blueprint

bp = Blueprint("auth", __name__)
