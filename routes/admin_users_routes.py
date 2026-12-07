from flask import Blueprint, render_template, redirect, url_for
from flask_login import login_required, current_user
from extensions import db
from models.user_model import User
from models.activity_model import Activity
from models.upload_model import Upload
from models.quarantine_model import Quarantine

admin_users_bp = Blueprint(
    "admin_users",
    __name__
)


@admin_users_bp.route("/admin/users")
@login_required
def users():
    if current_user.role != "Admin":
        return "Access Denied", 403

    all_users = User.query.order_by(User.id).all()

    return render_template(
        "admin_users.html",
        users=all_users
    )


@admin_users_bp.route("/admin/promote/<int:user_id>")
@login_required
def promote(user_id):
    if current_user.role != "Admin":
        return "Access Denied", 403

    user = User.query.get_or_404(user_id)
    user.role = "Admin"
    db.session.commit()

    return redirect(url_for("admin_users.users"))


@admin_users_bp.route("/admin/demote/<int:user_id>")
@login_required
def demote(user_id):
    if current_user.role != "Admin":
        return "Access Denied", 403

    user = User.query.get_or_404(user_id)

    if user.id != current_user.id:
        user.role = "User"
        db.session.commit()

    return redirect(url_for("admin_users.users"))


@admin_users_bp.route("/admin/delete/<int:user_id>")
@login_required
def delete(user_id):
    if current_user.role != "Admin":
        return "Access Denied", 403

    user = User.query.get_or_404(user_id)

    if user.id != current_user.id:
        # Delete activity logs
        Activity.query.filter_by(user_id=user.id).delete()

        # Delete quarantine records
        Quarantine.query.filter_by(user_id=user.id).delete()

        # Delete uploads
        Upload.query.filter_by(user_id=user.id).delete()

        # Delete user
        db.session.delete(user)
        db.session.commit()

    return redirect(url_for("admin_users.users"))
