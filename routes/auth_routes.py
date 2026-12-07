from flask import (
    Blueprint,
    render_template,
    redirect,
    url_for,
    flash,
    request,
    session,
    current_app
)
from flask_login import (
    login_user,
    logout_user,
    login_required,
    current_user
)

from extensions import db, limiter, oauth
from forms.user_forms import LinkAccountForm, AdminLoginForm
from models.user_model import User
from services.auth_service import AuthService
from services.activity_service import ActivityService
from utils.security import is_safe_url

auth_bp = Blueprint("auth", __name__)


# -------------------------------------------------------------
# Lazy Registration of Google OAuth with Authlib
# -------------------------------------------------------------
def _get_google_client():
    if "google" not in oauth._registry:
        oauth.register(
            name="google",
            server_metadata_url=current_app.config.get("GOOGLE_DISCOVERY_URL"),
            client_kwargs={"scope": "openid email profile"}
        )
    return oauth.google


# ---------------- HOME ----------------
@auth_bp.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard"))
    return render_template("home.html")


# ---------------- PUBLIC LOGIN (GOOGLE ONLY) ----------------
@auth_bp.route("/login", methods=["GET"])
@limiter.limit("30 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard"))

    next_page = request.args.get("next")
    safe_next = next_page if (next_page and is_safe_url(next_page)) else None
    return render_template("login.html", next_page=safe_next)


# ---------------- ADMIN LOGIN (LEGACY / ADMIN ACCESS) ----------------
@auth_bp.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def admin_login():
    if current_user.is_authenticated:
        if current_user.role == "Admin":
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("dashboard.dashboard"))

    form = AdminLoginForm()

    if form.validate_on_submit():
        success, message, user = AuthService.authenticate_admin(
            form.username.data,
            form.password.data
        )

        if success and user:
            login_user(user)
            ActivityService.log(
                user.id,
                "Admin Login",
                f"Administrator signed in via password ({user.username})"
            )

            next_page = request.args.get("next")
            if next_page and is_safe_url(next_page):
                return redirect(next_page)

            return redirect(url_for("admin.dashboard"))
        else:
            flash(message, "danger")

    return render_template("admin_login.html", form=form)


# ---------------- GOOGLE OIDC SIGN-IN ----------------
@auth_bp.route("/login/google")
@limiter.limit("15 per minute")
def google_login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard"))

    client_id = current_app.config.get("GOOGLE_CLIENT_ID")
    client_secret = current_app.config.get("GOOGLE_CLIENT_SECRET")

    if not client_id or not client_secret or "replace_with" in client_id:
        flash("Google Sign-In is not configured yet. Please configure GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.", "warning")
        return redirect(url_for("auth.login"))

    google = _get_google_client()
    redirect_uri = url_for("auth.google_callback", _external=True)

    # Store safe next url in session if provided
    next_page = request.args.get("next")
    if next_page and is_safe_url(next_page):
        session["oauth_next_url"] = next_page

    return google.authorize_redirect(redirect_uri)


# ---------------- GOOGLE OIDC CALLBACK ----------------
@auth_bp.route("/login/google/callback")
@limiter.limit("15 per minute")
def google_callback():
    google = _get_google_client()

    try:
        token = google.authorize_access_token()
    except Exception:
        flash("Google authentication could not be completed. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    # Extract user information from OpenID Connect token
    user_info = token.get("userinfo")
    if not user_info:
        try:
            user_info = google.parse_id_token(token)
        except Exception:
            user_info = None

    if not user_info:
        flash("Could not retrieve verified profile information from Google.", "danger")
        return redirect(url_for("auth.login"))

    # Validate Issuer
    issuer = user_info.get("iss")
    if issuer not in ("https://accounts.google.com", "accounts.google.com"):
        flash("Security verification failed: Invalid Google token issuer.", "danger")
        return redirect(url_for("auth.login"))

    # Validate Audience
    audience = user_info.get("aud")
    expected_aud = current_app.config.get("GOOGLE_CLIENT_ID")
    if audience != expected_aud:
        flash("Security verification failed: Invalid token audience.", "danger")
        return redirect(url_for("auth.login"))

    # Validate Verified Email
    if not user_info.get("email_verified"):
        flash("Your Google email is not verified. Please verify it with Google before signing in.", "warning")
        return redirect(url_for("auth.login"))

    google_sub = user_info.get("sub")
    email = user_info.get("email")
    full_name = user_info.get("name") or (email.split("@")[0] if email else "User")

    action, user, message = AuthService.handle_google_user(google_sub, email, full_name)

    # Case 1: Direct login for existing linked user
    if action == "login" and user:
        login_user(user)
        ActivityService.log(
            user.id,
            "Google Login",
            f"User signed in via Google OIDC ({user.email})"
        )
        flash("Signed in with Google successfully!", "success")
        next_url = session.pop("oauth_next_url", None)
        if next_url and is_safe_url(next_url):
            return redirect(next_url)
        return redirect(url_for("dashboard.dashboard"))

    # Case 2: Brand new Google-only user created
    elif action == "created" and user:
        login_user(user)
        ActivityService.log(
            user.id,
            "Google Registration",
            f"New user registered via Google OIDC ({user.email})"
        )
        flash("Welcome to SecureFilePortal! Your Google account has been registered.", "success")
        next_url = session.pop("oauth_next_url", None)
        if next_url and is_safe_url(next_url):
            return redirect(next_url)
        return redirect(url_for("dashboard.dashboard"))

    # Case 3: Email exists on a password account - DO NOT auto-link! Require authentication
    elif action == "link_required" and user:
        session["pending_google_link"] = {
            "google_sub": google_sub,
            "email": email,
            "user_id": user.id,
            "name": full_name
        }
        flash("An account with this email already exists. Enter your password to safely link your Google identity.", "info")
        return redirect(url_for("auth.link_account"))

    flash("An unexpected authentication error occurred.", "danger")
    return redirect(url_for("auth.login"))


# ---------------- SAFE ACCOUNT LINKING ----------------
@auth_bp.route("/auth/link-account", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def link_account():
    pending_link = session.get("pending_google_link")
    if not pending_link:
        flash("No pending Google account link request found.", "warning")
        return redirect(url_for("auth.login"))

    user = db.session.get(User, pending_link["user_id"])
    if not user:
        session.pop("pending_google_link", None)
        flash("User account not found.", "danger")
        return redirect(url_for("auth.login"))

    form = LinkAccountForm()

    if form.validate_on_submit():
        success, message = AuthService.link_google_account(
            user,
            form.password.data,
            pending_link["google_sub"]
        )

        if success:
            session.pop("pending_google_link", None)
            login_user(user)
            ActivityService.log(
                user.id,
                "Account Linked",
                f"User linked Google ID to existing password account ({user.email})"
            )
            flash("Google account successfully linked! Welcome back.", "success")
            return redirect(url_for("dashboard.dashboard"))
        else:
            flash(message, "danger")

    return render_template(
        "link_account.html",
        form=form,
        email=pending_link["email"]
    )


# ---------------- CANCEL ACCOUNT LINKING ----------------
@auth_bp.route("/auth/cancel-link")
def cancel_link():
    session.pop("pending_google_link", None)
    flash("Account linking cancelled.", "info")
    return redirect(url_for("auth.login"))


# ---------------- LOGOUT ----------------
@auth_bp.route("/logout")
@login_required
def logout():
    ActivityService.log(
        current_user.id,
        "Logout",
        "User logged out of the portal"
    )
    logout_user()
    flash("Logged out successfully.", "info")
    return redirect(url_for("auth.login"))
