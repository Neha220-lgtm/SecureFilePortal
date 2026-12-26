import os
import tempfile
import shutil
import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from extensions import db as _db
from models.user_model import User


class TestConfig:
    TESTING = True
    IS_PRODUCTION = False
    FLASK_ENV = "testing"
    SECRET_KEY = "test-secret-key-for-automated-testing-only-32bytes"
    JWT_SECRET_KEY = "test-jwt-secret-key-for-automated-testing-only-32bytes"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
    GOOGLE_CLIENT_ID = "test-google-client-id.apps.googleusercontent.com"
    GOOGLE_CLIENT_SECRET = "test-google-client-secret"
    GOOGLE_DISCOVERY_URL = "https://accounts.google.com/.well-known/openid-configuration"
    APP_BASE_URL = "http://localhost:5000"
    ADMIN_EMAILS = frozenset({"admin@example.com"})
    VT_API_KEY = ""
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024
    MAX_TOTAL_STORAGE_BYTES = 500 * 1024 * 1024


@pytest.fixture
def app():
    tmp_dir = tempfile.mkdtemp(prefix="sfp_test_")

    class LocalTestConfig(TestConfig):
        DATA_DIR = tmp_dir
        UPLOAD_FOLDER = os.path.join(tmp_dir, "uploads")
        QUARANTINE_FOLDER = os.path.join(tmp_dir, "quarantine")
        REPORTS_FOLDER = os.path.join(tmp_dir, "reports")

    application = create_app(LocalTestConfig)

    with application.app_context():
        _db.create_all()
        yield application
        _db.session.remove()
        _db.drop_all()

    shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def test_user(app):
    with app.app_context():
        user = User(
            full_name="Regular Test User",
            username="testuser",
            email="testuser@example.com",
            password_hash=generate_password_hash("Password123!"),
            role="User",
            is_verified=True,
            auth_provider="local"
        )
        _db.session.add(user)
        _db.session.commit()
        _db.session.refresh(user)
        _db.session.expunge(user)
        return user


@pytest.fixture
def google_user(app):
    with app.app_context():
        user = User(
            full_name="Google Regular User",
            username="googleuser",
            email="googleuser@example.com",
            password_hash=None,
            role="User",
            is_verified=True,
            google_id="google-regular-sub-001",
            auth_provider="google"
        )
        _db.session.add(user)
        _db.session.commit()
        _db.session.refresh(user)
        _db.session.expunge(user)
        return user


@pytest.fixture
def admin_user(app):
    with app.app_context():
        user = User(
            full_name="Admin User",
            username="adminuser",
            email="admin@example.com",
            password_hash=None,
            role="Admin",
            is_verified=True,
            google_id="google-admin-sub-001",
            auth_provider="google"
        )
        _db.session.add(user)
        _db.session.commit()
        _db.session.refresh(user)
        _db.session.expunge(user)
        return user
