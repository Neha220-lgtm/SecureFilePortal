def test_public_login_shows_only_google_signin(client):
    """
    Public login page must show Continue with Google as the only authentication method
    and must not expose password registration, forgot password, or email verification links.
    """
    response = client.get("/login")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    assert "Continue with Google" in html
    assert "/login/google" in html
    assert "Forgot password" not in html
    assert "Create Account" not in html
    assert "Resend email verification" not in html
    assert 'type="password"' not in html


def test_home_page_uses_google_signin(client):
    """
    Public home page must link to Google Sign-In and not to /register.
    """
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    assert "Continue with Google" in html
    assert "/login/google" in html
    assert "/register" not in html


def test_removed_email_password_routes_return_404(client):
    """
    Public registration, email verification, and password reset endpoints must be removed.
    """
    for removed_path in [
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


def test_admin_login_allows_admin_and_blocks_regular_users(client, test_user, admin_user):
    """
    Dedicated /admin/login allows existing Admin accounts with valid passwords,
    while rejecting wrong passwords and non-Admin accounts.
    """
    # 1. Non-admin user with valid password -> rejected
    res_user = client.post("/admin/login", data={
        "username": "testuser",
        "password": "Password123!"
    }, follow_redirects=True)
    assert res_user.status_code == 200
    assert b"Invalid administrator credentials" in res_user.data

    # 2. Admin with wrong password -> rejected
    res_bad = client.post("/admin/login", data={
        "username": "adminuser",
        "password": "WrongPassword!"
    }, follow_redirects=True)
    assert res_bad.status_code == 200
    assert b"Invalid administrator credentials" in res_bad.data

    # 3. Admin with valid password -> allowed
    res_ok = client.post("/admin/login", data={
        "username": "adminuser",
        "password": "AdminPass123!"
    }, follow_redirects=True)
    assert res_ok.status_code == 200
    assert b"Admin" in res_ok.data


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.get_json() == {"status": "ok"}
