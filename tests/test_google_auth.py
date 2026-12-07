from unittest.mock import MagicMock
import routes.auth_routes as auth_routes
from extensions import db
from models.user_model import User
from services.auth_service import AuthService


def test_new_google_user_creation(app):
    """
    Brand new Google user:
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


def test_existing_google_user_direct_login(app):
    """
    User already linked with this Google ID logs in directly.
    """
    with app.app_context():
        AuthService.handle_google_user(
            google_sub="google-sub-existing-456",
            email="existinggoogle@example.com",
            full_name="Existing Google User"
        )

        action, user, msg = AuthService.handle_google_user(
            google_sub="google-sub-existing-456",
            email="existinggoogle@example.com",
            full_name="Existing Google User"
        )

        assert action == "login"
        assert user.google_id == "google-sub-existing-456"


def test_prevents_automatic_account_takeover_when_email_matches(app, test_user):
    """
    CRITICAL SECURITY TEST:
    If an existing password-based account has email 'testuser@example.com',
    a Google identity presenting that same email MUST NOT be automatically linked.
    It must require authentication (link_required).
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
    - Invalid password -> Fails
    - Valid password -> Links successfully and sets auth_provider='both'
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
        assert "incorrect password" in msg.lower()
        assert u.google_id is None

        success2, msg2 = AuthService.link_google_account(
            user=u,
            password="Password123!",
            google_sub="verified-google-sub-999"
        )
        assert success2 is True
        assert u.google_id == "verified-google-sub-999"
        assert u.auth_provider == "both"


def test_google_callback_validates_oidc_claims_and_creates_user(client, app, monkeypatch):
    """
    Simulates Google OIDC callback validating issuer, audience, and verified email,
    auto-registering a new user with role='User' and logging them in.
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

    res = client.get("/login/google/callback", follow_redirects=True)
    assert res.status_code == 200
    assert b"OIDC User" in res.data

    with app.app_context():
        user = User.query.filter_by(google_id="oidc-sub-001").first()
        assert user is not None
        assert user.role == "User"
        assert user.is_verified is True
        assert user.password_hash is None


def test_google_callback_rejects_bad_issuer_aud_or_unverified_email(client, app, monkeypatch):
    """
    Google callback must reject invalid issuer, wrong audience, or unverified email.
    """
    cases = [
        {
            "iss": "https://evil.example.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": True,
            "sub": "s1",
            "email": "bad1@gmail.com",
        },
        {
            "iss": "https://accounts.google.com",
            "aud": "wrong-client-id",
            "email_verified": True,
            "sub": "s2",
            "email": "bad2@gmail.com",
        },
        {
            "iss": "https://accounts.google.com",
            "aud": app.config["GOOGLE_CLIENT_ID"],
            "email_verified": False,
            "sub": "s3",
            "email": "bad3@gmail.com",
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

    # Wrong password fails
    bad = client.post("/auth/link-account", data={"password": "Wrong!"}, follow_redirects=True)
    assert b"Incorrect password" in bad.data

    # Correct password links and logs in
    ok = client.post("/auth/link-account", data={"password": "Password123!"}, follow_redirects=True)
    assert ok.status_code == 200
    assert b"Regular Test User" in ok.data

    with app.app_context():
        u = db.session.get(User, test_user.id)
        assert u.google_id == "link-sub-777"
        assert u.auth_provider == "both"


def test_api_login_handles_google_only_user_safely(client, app):
    """
    /api/login must return 401 cleanly (not 500 TypeError) if called for a Google-only user.
    """
    with app.app_context():
        AuthService.handle_google_user(
            google_sub="api-google-sub",
            email="apigoogle@example.com",
            full_name="API Google"
        )
        u = User.query.filter_by(email="apigoogle@example.com").first()
        uname = u.username

    res = client.post("/api/login", json={"username": uname, "password": "anything"})
    assert res.status_code == 401
