import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Load environment variables from .env file if it exists
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _normalize_database_url(url: str) -> str:
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql://", 1)
    return url


def parse_admin_emails(raw_value: str) -> frozenset:
    return frozenset(
        email.strip().lower()
        for email in (raw_value or "").split(",")
        if email.strip()
    )


class Config:
    # -----------------------------
    # Flask Environment & Secrets
    # -----------------------------
    FLASK_ENV = os.environ.get("FLASK_ENV", "development").lower()
    IS_PRODUCTION = FLASK_ENV == "production"

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-insecure-secret-key-change-in-production")
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "dev-insecure-jwt-key-change-in-production")
    VT_API_KEY = os.environ.get("VT_API_KEY", "")

    APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:5000").rstrip("/")
    PREFERRED_URL_SCHEME = "https" if IS_PRODUCTION else "http"

    # -----------------------------
    # Administrator Allowlist (Google Verified Emails)
    # -----------------------------
    ADMIN_EMAILS = parse_admin_emails(os.environ.get("ADMIN_EMAILS", ""))

    # -----------------------------
    # Persistent Data & Storage Paths
    # -----------------------------
    # Set DATA_DIR (e.g. /var/data) on cloud hosting with a persistent disk
    DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", BASE_DIR))

    SQLALCHEMY_DATABASE_URI = _normalize_database_url(
        os.environ.get(
            "DATABASE_URL",
            "sqlite:///" + os.path.join(DATA_DIR, "database.db")
        )
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", os.path.join(DATA_DIR, "uploads"))
    QUARANTINE_FOLDER = os.environ.get("QUARANTINE_FOLDER", os.path.join(DATA_DIR, "quarantine"))
    REPORTS_FOLDER = os.environ.get("REPORTS_FOLDER", os.path.join(DATA_DIR, "reports"))

    # File Upload & Storage Safeguards
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 20 * 1024 * 1024))  # 20 MB per request
    MAX_TOTAL_STORAGE_BYTES = int(os.environ.get("MAX_TOTAL_STORAGE_BYTES", 500 * 1024 * 1024))  # 500 MB total cap

    # -----------------------------
    # JWT Configuration
    # -----------------------------
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=24)

    # -----------------------------
    # Session Cookie & Security
    # -----------------------------
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_PRODUCTION
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = IS_PRODUCTION
    REMEMBER_COOKIE_SAMESITE = "Lax"

    # -----------------------------
    # Google OAuth 2.0 / OIDC
    # -----------------------------
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_DISCOVERY_URL = os.environ.get(
        "GOOGLE_DISCOVERY_URL",
        "https://accounts.google.com/.well-known/openid-configuration"
    )

    # -----------------------------
    # Rate Limiting
    # -----------------------------
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_DEFAULT = "200 per day;50 per hour"
