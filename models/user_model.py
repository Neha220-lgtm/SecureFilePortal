from datetime import datetime
from extensions import db
from flask_login import UserMixin


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)

    full_name = db.Column(db.String(100), nullable=False)

    username = db.Column(db.String(50), unique=True, nullable=False)

    email = db.Column(db.String(120), unique=True, nullable=False)

    # Password hash is nullable to support Google-only users
    password_hash = db.Column(db.String(255), nullable=True)

    role = db.Column(db.String(20), default="User", nullable=False)

    # Email verification status
    is_verified = db.Column(db.Boolean, default=False, nullable=False)

    # Google OAuth 2.0 / OpenID Connect stable subject identifier (sub)
    google_id = db.Column(db.String(100), unique=True, nullable=True)

    # Authentication provider: 'local', 'google', or 'both'
    auth_provider = db.Column(db.String(20), default="local", nullable=False)

    # Single-use token tracking identifiers (invalidated on use)
    verification_token_id = db.Column(db.String(64), nullable=True)
    reset_token_id = db.Column(db.String(64), nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def has_password(self):
        return bool(self.password_hash)

    @property
    def is_google_linked(self):
        return bool(self.google_id)

    def __repr__(self):
        return f"<User {self.username}>"
