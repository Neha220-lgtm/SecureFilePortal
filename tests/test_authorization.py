from flask_jwt_extended import create_access_token
from werkzeug.security import generate_password_hash

from extensions import db
from models.user_model import User
from utils.security import is_safe_url


def test_unauthenticated_access_redirects_to_login(client):
    """
    Unauthenticated users must be redirected to the login page.
    """
    for route in ["/dashboard", "/upload", "/history", "/logs", "/quarantine", "/admin", "/admin/users", "/admin/files"]:
        response = client.get(route)
        assert response.status_code in (302, 401)
        assert "/login" in response.headers.get("Location", "")


def test_standard_user_denied_all_admin_routes_and_hides_admin_ui(client, app, google_user):
    """
    Regular Google users must be blocked from all admin endpoints with 403
    and must NOT see administrative navigation or dashboard switch links in HTML.
    """
    user_id = google_user.id
    with client.session_transaction() as sess:
        sess["_user_id"] = str(user_id)
        sess["_fresh"] = True

    # Verify user dashboard HTML hides all admin links and controls
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    html = dash.get_data(as_text=True)
    assert "Admin Panel" not in html
    assert "User Management" not in html
    assert "File Management" not in html
    assert "Switch to Admin Dashboard" not in html
    assert "/admin/files" not in html

    # Verify every admin route returns 403
    for admin_route in [
        "/admin",
        "/admin/users",
        "/admin/files",
        "/admin/promote/1",
        "/admin/demote/1",
        "/admin/delete/1",
        "/admin/files/view/1",
        "/admin/files/delete/1",
    ]:
        response = client.get(admin_route)
        assert response.status_code == 403
        assert b"Access Denied" in response.data


def test_authorized_admin_can_access_admin_and_switch_dashboards(client, app, admin_user):
    """
    Allowlisted Google OIDC admins can access all admin routes and switch seamlessly
    between User Dashboard and Admin Dashboard without re-authenticating.
    """
    admin_id = admin_user.id
    with client.session_transaction() as sess:
        sess["_user_id"] = str(admin_id)
        sess["_fresh"] = True

    # 1. Admin Dashboard shows Switch to User Dashboard button
    admin_dash = client.get("/admin")
    assert admin_dash.status_code == 200
    admin_html = admin_dash.get_data(as_text=True)
    assert "Switch to User Dashboard" in admin_html
    assert "/dashboard" in admin_html

    # 2. Switching to User Dashboard works and shows Switch to Admin Dashboard button
    user_dash = client.get("/dashboard")
    assert user_dash.status_code == 200
    user_html = user_dash.get_data(as_text=True)
    assert "Switch to Admin Dashboard" in user_html
    assert "Admin Panel" in user_html

    # 3. Other admin views succeed
    assert client.get("/admin/users").status_code == 200
    assert client.get("/admin/files").status_code == 200


def test_db_role_and_existing_session_cannot_bypass_admin_emails_allowlist(client, app):
    """
    CRITICAL SECURITY TEST:
    Even if a user has role='Admin' in the database and an active session cookie,
    if their email is NOT in ADMIN_EMAILS (or google_id is missing), they must be blocked (403).
    """
    with app.app_context():
        rogue_db_admin = User(
            full_name="Rogue DB Admin",
            username="rogueadmin",
            email="notallowlisted@example.com",
            password_hash=generate_password_hash("Pass123!"),
            role="Admin",
            is_verified=True,
            google_id="rogue-google-sub",
            auth_provider="google"
        )
        unlinked_db_admin = User(
            full_name="Unlinked Local Admin",
            username="localadmin",
            email="admin@example.com",  # Even if email matches, no Google OIDC google_id!
            password_hash=generate_password_hash("Pass123!"),
            role="Admin",
            is_verified=True,
            google_id=None,
            auth_provider="local"
        )
        db.session.add_all([rogue_db_admin, unlinked_db_admin])
        db.session.commit()
        rogue_id = rogue_db_admin.id
        unlinked_id = unlinked_db_admin.id

    # 1. Rogue DB admin (not in ADMIN_EMAILS) blocked even with active session
    with client.session_transaction() as sess:
        sess["_user_id"] = str(rogue_id)
        sess["_fresh"] = True
    assert client.get("/admin").status_code == 403
    assert b"Switch to Admin Dashboard" not in client.get("/dashboard").data

    # 2. Unlinked local DB admin (no google_id) blocked even with active session
    with client.session_transaction() as sess:
        sess["_user_id"] = str(unlinked_id)
        sess["_fresh"] = True
    assert client.get("/admin").status_code == 403


def test_removing_email_from_allowlist_revokes_existing_session_immediately(client, app, admin_user):
    """
    If an admin's email is removed from ADMIN_EMAILS, an existing session immediately loses admin access.
    """
    admin_id = admin_user.id
    with client.session_transaction() as sess:
        sess["_user_id"] = str(admin_id)
        sess["_fresh"] = True

    assert client.get("/admin").status_code == 200

    # Simulate removing admin@example.com from ADMIN_EMAILS
    app.config["ADMIN_EMAILS"] = frozenset()
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/files").status_code == 403


def test_role_escalation_promote_demote_routes_are_blocked(client, app, admin_user, google_user):
    """
    Even an authorized admin cannot promote another user via /admin/promote/<id>;
    admin privileges are controlled exclusively by ADMIN_EMAILS.
    """
    admin_id = admin_user.id
    target_id = google_user.id

    with client.session_transaction() as sess:
        sess["_user_id"] = str(admin_id)
        sess["_fresh"] = True

    res = client.get(f"/admin/promote/{target_id}")
    assert res.status_code == 403

    with app.app_context():
        target = db.session.get(User, target_id)
        assert target.role == "User"


def test_api_admin_endpoint_enforces_allowlist_and_blocks_forged_jwt_claims(client, app, google_user, admin_user):
    """
    /api/admin/summary must enforce server-side allowlist verification from DB,
    rejecting regular users even if a JWT contains forged role='Admin' claims.
    """
    with app.app_context():
        regular_token = create_access_token(
            identity=str(google_user.id),
            additional_claims={"role": "Admin"}  # Untrusted claim attempt
        )
        admin_token = create_access_token(identity=str(admin_user.id))

    # Regular user with forged Admin claim -> 403 Access Denied
    res_user = client.get(
        "/api/admin/summary",
        headers={"Authorization": f"Bearer {regular_token}"}
    )
    assert res_user.status_code == 403

    # Also /api/profile reports effective role = User
    prof_user = client.get(
        "/api/profile",
        headers={"Authorization": f"Bearer {regular_token}"}
    )
    assert prof_user.status_code == 200
    assert prof_user.get_json()["is_admin"] is False
    assert prof_user.get_json()["role"] == "User"

    # Allowlisted Google admin -> 200
    res_admin = client.get(
        "/api/admin/summary",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res_admin.status_code == 200
    assert "total_users" in res_admin.get_json()


def test_safe_redirect_validation(app):
    """
    Tests open redirect defense. Only relative paths or matching hosts are allowed.
    """
    with app.test_request_context("http://localhost:5000/login"):
        assert is_safe_url("/dashboard") is True
        assert is_safe_url("/admin/files") is True
        assert is_safe_url("http://localhost:5000/history") is True

        assert is_safe_url("https://malicious-attacker.com") is False
        assert is_safe_url("http://attacker.com/login") is False
        assert is_safe_url("//malicious.com") is False
        assert is_safe_url("") is False
        assert is_safe_url(None) is False
