def test_public_login_shows_only_google_signin(client):
    """
    Single public login page must show Continue with Google as the sole authentication method
    and must not expose password login, admin login links, registration, or forgot password.
    """
    response = client.get("/login")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    assert "Continue with Google" in html
    assert "/login/google" in html
    assert "Forgot password" not in html
    assert "Create Account" not in html
    assert "Resend email verification" not in html
    assert "Admin Sign In" not in html
    assert "/admin/login" not in html
    assert 'type="password"' not in html


def test_home_page_uses_google_signin_only(client):
    """
    Public home page must link to Google Sign-In and not to /register or /admin/login.
    """
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    assert "Continue with Google" in html
    assert "/login/google" in html
    assert "/register" not in html
    assert "/admin/login" not in html


def test_removed_password_and_admin_login_routes_return_404(client):
    """
    Separate admin login, registration, email verification, and password reset endpoints must be removed.
    """
    for removed_path in [
        "/admin/login",
        "/register",
        "/forgot-password",
        "/resend-verification",
        "/verify-email/dummy-token",
        "/reset-password/dummy-token",
    ]:
        res = client.get(removed_path)
        assert res.status_code == 404


def test_public_login_rejects_post_requests(client):
    """
    Public /login only accepts GET (authentication happens via Google OIDC).
    """
    res = client.post("/login", data={"username": "a", "password": "b"})
    assert res.status_code == 405


def test_api_password_login_is_disabled(client):
    """
    Password-based authentication via /api/login must be disabled.
    """
    res = client.post("/api/login", json={"username": "adminuser", "password": "anything"})
    assert res.status_code == 403
    assert "disabled" in res.get_json()["message"].lower()


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.get_json() == {"status": "ok"}
