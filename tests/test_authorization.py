from utils.security import is_safe_url


def test_unauthenticated_access_redirects_to_login(client):
    """
    Unauthenticated users must be redirected to the login page.
    """
    for route in ["/dashboard", "/upload", "/history", "/logs", "/quarantine", "/admin"]:
        response = client.get(route)
        assert response.status_code in (302, 401)
        assert "/login" in response.headers.get("Location", "")


def test_standard_user_denied_admin_access(client, app, test_user):
    """
    Regular users must be blocked from admin endpoints with a 403 Forbidden.
    """
    test_user_id = test_user.id
    with client.session_transaction() as sess:
        sess["_user_id"] = str(test_user_id)
        sess["_fresh"] = True

    for admin_route in ["/admin", "/admin/users", "/admin/files"]:
        response = client.get(admin_route)
        assert response.status_code == 403
        assert b"Access Denied" in response.data


def test_admin_user_allowed_admin_access(client, app, admin_user):
    """
    Admin users can access all admin management panels.
    """
    admin_user_id = admin_user.id
    with client.session_transaction() as sess:
        sess["_user_id"] = str(admin_user_id)
        sess["_fresh"] = True

    for admin_route in ["/admin", "/admin/users", "/admin/files"]:
        response = client.get(admin_route)
        assert response.status_code == 200


def test_safe_redirect_validation(app):
    """
    Tests open redirect defense. Only relative paths or matching hosts are allowed.
    """
    with app.test_request_context("http://localhost:5000/login"):
        assert is_safe_url("/dashboard") is True
        assert is_safe_url("/admin/files") is True
        assert is_safe_url("http://localhost:5000/history") is True

        # External or malicious targets must be rejected
        assert is_safe_url("https://malicious-attacker.com") is False
        assert is_safe_url("http://attacker.com/login") is False
        assert is_safe_url("//malicious.com") is False
        assert is_safe_url("") is False
        assert is_safe_url(None) is False
