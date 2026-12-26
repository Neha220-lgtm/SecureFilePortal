import re
from werkzeug.security import check_password_hash
from extensions import db
from models.user_model import User
from utils.security import is_email_allowlisted_admin


class AuthService:

    @staticmethod
    def _resolve_role_for_verified_google_email(email: str) -> str:
        """
        Determines user role strictly from the ADMIN_EMAILS allowlist.
        Never permits self-selected roles.
        """
        return "Admin" if is_email_allowlisted_admin(email) else "User"

    @staticmethod
    def handle_google_user(google_sub, email, full_name):
        """
        Processes verified Google OIDC authentication.
        1. If user with matching google_sub exists -> sync verified role with ADMIN_EMAILS and log in.
        2. If user with matching email exists -> NEVER auto-link if password account! Return ('link_required', existing_user).
        3. If no matching user -> automatically register a new Google-only user with role derived from ADMIN_EMAILS.
        """
        if not google_sub or not email:
            return "error", None, "Invalid Google profile details."

        email = email.strip().lower()
        target_role = AuthService._resolve_role_for_verified_google_email(email)

        # 1. Existing user already linked to this Google subject identifier
        user_by_google = User.query.filter_by(google_id=google_sub).first()
        if user_by_google:
            # Always synchronize role with current ADMIN_EMAILS allowlist
            user_by_google.is_verified = True
            user_by_google.role = target_role
            if full_name and not user_by_google.full_name:
                user_by_google.full_name = full_name.strip()[:100]
            db.session.commit()
            return "login", user_by_google, "Google Sign-In successful."

        # 2. Existing user with this email but not linked to this Google ID
        existing_user_by_email = User.query.filter(User.email.ilike(email)).first()
        if existing_user_by_email:
            # Never overwrite a different existing google_id
            if existing_user_by_email.google_id and existing_user_by_email.google_id != google_sub:
                return "error", None, "This email is already linked to a different Google identity."
            # SECURITY: Never automatically link a Google identity to an existing password account by email alone
            return "link_required", existing_user_by_email, "Account linking required."

        # 3. Brand new user -> Automatically register Google-only account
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
            role=target_role,        # 'Admin' ONLY if explicitly in ADMIN_EMAILS, else 'User'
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
        Safely links a verified Google subject ID to an existing local account after verifying password authentication.
        Syncs role strictly against ADMIN_EMAILS.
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
        user.role = AuthService._resolve_role_for_verified_google_email(user.email)

        db.session.commit()
        return True, "Your Google account has been successfully linked."
