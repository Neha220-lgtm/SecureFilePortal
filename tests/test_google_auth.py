from unittest.mock import MagicMock
import routes.auth_routes as auth_routes
from extensions import db
from models.user_model import User
from services.auth_service import AuthService


def test_new_google_user_creation(app):
    """
    Brand new non-allowlisted Google user:
    - Automatically verified
    - No password required (password_hash is None)
    - Role defaults to 'User' (never Admin)
    - Auth provider set to 'google'
    - Stable google_id stored
    """
    with app.app_context():
        action, user, msg = AuthService.handle_google_user(
            google_sub="google-sub-unique-123",
            email="newgoogleuser@example.com",
            full_name="Google Newbie"
        )

        assert action == "created"
        assert user is not None
        assert user.google_id == "google-sub-unique-123"
        assert user.email == "newgoogleuser@example.com"
        assert user.is_verified is True
        assert user.password_hash is None
        assert user.role == "User"
        assert user.auth_provider == "google"


def test_allowlisted_google_admin_auto_provisioned_after_db_reset(client, app, monkeypatch):
    """
    Simulates Render's temporary SQLite database resetting (empty users table).
    When an ADMIN_EMAILS-authorized admin signs in with Google OIDC:
    - Automatically created with role='Admin' and google_id set
    - Redirected directly to /admin (Admin Dashboard)
    """
    mock_google = MagicMock()
    mock_google.authorize_access_token.return_value = {
        "userinfo": {
            "iss": "https://accounts.google.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": True,
            "sub": "fresh-admin-sub-001",
            "email": "admin@example.com",
            "name": "Portal Admin"
        }
    }
    monkeypatch.setattr(auth_routes, "_get_google_client", lambda: mock_google)

    res = client.get("/login/google/callback", follow_redirects=False)
    assert res.status_code == 302
    assert res.headers["Location"].endswith("/admin")

    admin_page = client.get("/admin")
    assert admin_page.status_code == 200
    assert b"Portal Admin" in admin_page.data

    with app.app_context():
        user = User.query.filter_by(google_id="fresh-admin-sub-001").first()
        assert user is not None
        assert user.role == "Admin"
        assert user.is_verified is True


def test_normal_google_user_redirects_to_user_dashboard(client, app, monkeypatch):
    """
    Normal non-allowlisted Google user is created with role='User' and redirected to /dashboard.
    """
    mock_google = MagicMock()
    mock_google.authorize_access_token.return_value = {
        "userinfo": {
            "iss": "https://accounts.google.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": True,
            "sub": "oidc-sub-001",
            "email": "oidcuser@gmail.com",
            "name": "OIDC User"
        }
    }
    monkeypatch.setattr(auth_routes, "_get_google_client", lambda: mock_google)

    res = client.get("/login/google/callback", follow_redirects=False)
    assert res.status_code == 302
    assert res.headers["Location"].endswith("/dashboard")

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"OIDC User" in dash.data

    with app.app_context():
        user = User.query.filter_by(google_id="oidc-sub-001").first()
        assert user is not None
        assert user.role == "User"
        assert user.is_verified is True
        assert user.password_hash is None


def test_prevents_automatic_account_takeover_when_email_matches(app, test_user):
    """
    If an existing local password-based account has email 'testuser@example.com',
    a Google identity presenting that same email MUST NOT be automatically linked.
    """
    test_user_id = test_user.id
    with app.app_context():
        action, user, msg = AuthService.handle_google_user(
            google_sub="attacker-or-new-google-sub-789",
            email="testuser@example.com",
            full_name="Test User From Google"
        )

        assert action == "link_required"
        assert user.id == test_user_id
        refreshed = db.session.get(User, test_user_id)
        assert refreshed.google_id is None


def test_safe_account_linking_with_password(app, test_user):
    """
    When linking is required, user must authenticate with their existing password.
    """
    test_user_id = test_user.id
    with app.app_context():
        u = db.session.get(User, test_user_id)

        success, msg = AuthService.link_google_account(
            user=u,
            password="WrongPassword123!",
            google_sub="verified-google-sub-999"
        )
        assert success is False
        assert u.google_id is None

        success2, msg2 = AuthService.link_google_account(
            user=u,
            password="Password123!",
            google_sub="verified-google-sub-999"
        )
        assert success2 is True
        assert u.google_id == "verified-google-sub-999"
        assert u.auth_provider == "both"
        assert u.role == "User"


def test_google_callback_rejects_bad_issuer_aud_or_unverified_email(client, app, monkeypatch):
    """
    Google callback must reject invalid issuer, wrong audience, or unverified email
    — even if the email matches ADMIN_EMAILS!
    """
    cases = [
        {
            "iss": "https://evil.example.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": True,
            "sub": "s1",
            "email": "admin@example.com",
        },
        {
            "iss": "https://accounts.google.com",
            "aud": "wrong-client-id",
            "email_verified": True,
            "sub": "s2",
            "email": "admin@example.com",
        },
        {
            "iss": "https://accounts.google.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": False,
            "sub": "s3",
            "email": "admin@example.com",
        },
    ]

    for claims in cases:
        mock_google = MagicMock()
        mock_google.authorize_access_token.return_value = {"userinfo": claims}
        monkeypatch.setattr(auth_routes, "_get_google_client", lambda: mock_google)

        res = client.get("/login/google/callback", follow_redirects=True)
        assert res.status_code == 200
        with app.app_context():
            assert User.query.filter_by(google_id=claims["sub"]).first() is None


def test_google_callback_triggers_safe_account_linking_flow(client, app, test_user, monkeypatch):
    """
    When Google callback returns an email matching an existing local user,
    user is redirected to /auth/link-account and must verify password.
    """
    mock_google = MagicMock()
    mock_google.authorize_access_token.return_value = {
        "userinfo": {
            "iss": "https://accounts.google.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": True,
            "sub": "link-sub-777",
            "email": "testuser@example.com",
            "name": "Regular Test User"
        }
    }
    monkeypatch.setattr(auth_routes, "_get_google_client", lambda: mock_google)

    res = client.get("/login/google/callback", follow_redirects=False)
    assert res.status_code == 302
    assert "/auth/link-account" in res.headers["Location"]

    bad = client.post("/auth/link-account", data={"password": "Wrong!"}, follow_redirects=True)
    assert b"Incorrect password" in bad.data

    ok = client.post("/auth/link-account", data={"password": "Password123!"}, follow_redirects=True)
    assert ok.status_code == 200
    assert b"Regular Test User" in ok.data

    with app.app_context():
        u = db.session.get(User, test_user.id)
        assert u.google_id == "link-sub-777"
        assert u.auth_provider == "both"
