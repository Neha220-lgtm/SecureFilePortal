from flask import Blueprint, render_template
from flask_login import login_required, current_user

from models.user_model import User
from models.upload_model import Upload
from models.activity_model import Activity

admin_bp = Blueprint(
    "admin",
    __name__
)

@admin_bp.route("/admin")
@login_required
def dashboard():

    if current_user.role != "Admin":
        return "Access Denied", 403

    total_users = User.query.count()

    total_files = Upload.query.count()

    suspicious_files = Upload.query.filter_by(
        risk_level="Suspicious"
    ).count()

    recent_users = (
        User.query
        .order_by(User.created_at.desc())
        .limit(5)
        .all()
    )

    recent_uploads = (
        Upload.query
        .order_by(Upload.upload_time.desc())
        .limit(5)
        .all()
    )

    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_files=total_files,
        suspicious_files=suspicious_files,
        recent_users=recent_users,
        recent_uploads=recent_uploads
    )