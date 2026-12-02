"""
VeriLink AI: Flask extensions, created once here and connected to the app in create_app().
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import MetaData

# Predictable names for indexes and constraints, so database migrations stay reliable.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

db = SQLAlchemy(metadata=MetaData(naming_convention=NAMING_CONVENTION))  # ORM: safe, parameterised queries (SR-16)
migrate = Migrate()                     # version-controlled database changes
login_manager = LoginManager()          # sessions for signed-in users (Step 6)
csrf = CSRFProtect()                    # CSRF token on every form and POST request (SR-11)
limiter = Limiter(                      # rate limiting per IP address (SR-03, FR-09)
    key_func=get_remote_address,
    default_limits=["300 per hour"],
)
