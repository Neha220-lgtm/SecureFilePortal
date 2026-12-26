from flask import Blueprint, render_template, redirect, url_for, flash
from flask_login import current_user
from extensions import db
from models.user_model import User
from models.activity_model import Activity
from models.upload_model import Upload
from models.quarantine_model import Quarantine
from utils.security import admin_required, is_email_allowlisted_admin

admin_users_bp = Blueprint(
    "admin_users",
    __name__
)


@admin_users_bp.route("/admin/users")
@admin_required
def users():
    all_users = User.query.order_by(User.id).all()

    return render_template(
        "admin_users.html",
        users=all_users
    )


@admin_users_bp.route("/admin/promote/<int:user_id>")
@admin_required
def promote(user_id):
    # Role escalation via UI/route is disabled: admin privileges are controlled solely by ADMIN_EMAILS
    return "Administrator roles are managed exclusively via the ADMIN_EMAILS allowlist.", 403


@admin_users_bp.route("/admin/demote/<int:user_id>")
@admin_required
def demote(user_id):
    # Role changes via UI/route are disabled: admin privileges are controlled solely by ADMIN_EMAILS
    return "Administrator roles are managed exclusively via the ADMIN_EMAILS allowlist.", 403


@admin_users_bp.route("/admin/delete/<int:user_id>")
@admin_required
def delete(user_id):
    user = db.get_or_404(User, user_id)

    if user.id != current_user.id and not is_email_allowlisted_admin(user.email):
        Activity.query.filter_by(user_id=user.id).delete()
        Quarantine.query.filter_by(user_id=user.id).delete()
        Upload.query.filter_by(user_id=user.id).delete()
        db.session.delete(user)
        db.session.commit()
        flash("User deleted.", "info")

    return redirect(url_for("admin_users.users"))
