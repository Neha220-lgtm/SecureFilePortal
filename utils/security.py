from functools import wraps
from urllib.parse import urlparse, urljoin
from flask import request, current_app
from flask_login import login_required, current_user


def is_safe_url(target):
    """
    Validates that a redirect URL is safe (relative URL or matches request host).
    Prevents open-redirect attacks.
    """
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ("http", "https")
        and ref_url.netloc == test_url.netloc
    )


def is_email_allowlisted_admin(email: str) -> bool:
    """
    Returns True only if the given email is explicitly listed in ADMIN_EMAILS.
    """
    if not email:
        return False
    admin_emails = current_app.config.get("ADMIN_EMAILS", frozenset())
    return email.strip().lower() in admin_emails


def is_admin_user(user) -> bool:
    """
    Strict server-side administrator verification.
    Requires:
      1. Authenticated user
      2. Verified email
      3. Valid Google OIDC subject identifier (google_id)
      4. Database role == 'Admin'
      5. Email explicitly present in ADMIN_EMAILS allowlist
    Existing sessions or database role values alone can NEVER bypass ADMIN_EMAILS.
    """
    if not user or not getattr(user, "is_authenticated", False):
        return False
    if not getattr(user, "is_verified", False):
        return False
    if not getattr(user, "google_id", None):
        return False
    if getattr(user, "role", None) != "Admin":
        return False
    return is_email_allowlisted_admin(getattr(user, "email", ""))


def admin_required(view_func):
    """
    Route decorator enforcing authenticated + allowlisted Google OIDC administrator access.
    """
    @wraps(view_func)
    @login_required
    def wrapped(*args, **kwargs):
        if not is_admin_user(current_user):
            return "Access Denied", 403
        return view_func(*args, **kwargs)
    return wrapped
