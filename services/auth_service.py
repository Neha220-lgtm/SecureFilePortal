import re
from werkzeug.security import check_password_hash
from extensions import db
from models.user_model import User


class AuthService:

    @staticmethod
    def handle_google_user(google_sub, email, full_name):
        """
        Processes Google OIDC authentication.
        1. If user with matching google_sub exists -> log in directly.
        2. If user with matching email exists -> NEVER auto-link! Return ('link_required', existing_user).
        3. If no matching user -> automatically register a new Google-only user with role='User', is_verified=True.
        """
        if not google_sub or not email:
            return "error", None, "Invalid Google profile details."

        email = email.strip().lower()

        # 1. Existing user already linked to this Google ID
        user_by_google = User.query.filter_by(google_id=google_sub).first()
        if user_by_google:
            return "login", user_by_google, "Google Sign-In successful."

        # 2. Existing user with this email but not linked to this Google ID
        existing_user_by_email = User.query.filter(User.email.ilike(email)).first()
        if existing_user_by_email:
            # SECURITY: Never automatically link a Google identity to an existing account by email alone
            return "link_required", existing_user_by_email, "Account linking required."

        # 3. Brand new user -> Automatically create Google-only account
        base_username = re.sub(r"[^a-zA-Z0-9_]", "", email.split("@")[0])[:40] or "user"
        username = base_username
        counter = 1
        while User.query.filter_by(username=username).first():
            username = f"{base_username}_{counter}"
            counter += 1

        new_user = User(
            full_name=(full_name or email.split("@")[0]).strip()[:100],
            username=username,
            email=email,
            password_hash=None,      # Google-only user without local password
            role="User",             # Always regular User role, never Admin automatically
            is_verified=True,        # Verified by Google OIDC
            google_id=google_sub,
            auth_provider="google"
        )

        db.session.add(new_user)
        db.session.commit()

        return "created", new_user, "Account created successfully with Google."

    @staticmethod
    def link_google_account(user, password, google_sub):
        """
        Safely links a Google subject ID to an existing local account after verifying password authentication.
        """
        if not user.password_hash:
            return False, "This account does not have a local password to verify."

        if not check_password_hash(user.password_hash, password):
            return False, "Incorrect password. Account linking failed."

        # Ensure no other user is linked to this google_id
        other_user = User.query.filter_by(google_id=google_sub).first()
        if other_user and other_user.id != user.id:
            return False, "This Google account is already linked to another user."

        user.google_id = google_sub
        user.is_verified = True
        user.auth_provider = "both"

        db.session.commit()
        return True, "Your Google account has been successfully linked."

    @staticmethod
    def authenticate_admin(identifier, password):
        """
        Authenticates an existing administrator account using username/email and password.
        Used exclusively on the dedicated /admin/login route so existing local admins
        retain secure access without exposing public email/password login.
        """
        identifier = (identifier or "").strip()
        if not identifier or not password:
            return False, "Invalid administrator credentials.", None

        user = User.query.filter(
            (User.username.ilike(identifier)) | (User.email.ilike(identifier))
        ).first()

        # Always perform generic rejection to prevent enumeration or non-admin access
        if not user or not user.password_hash:
            return False, "Invalid administrator credentials.", None

        if not check_password_hash(user.password_hash, password):
            return False, "Invalid administrator credentials.", None

        if user.role != "Admin":
            return False, "Invalid administrator credentials.", None

        return True, "Administrator login successful.", user
