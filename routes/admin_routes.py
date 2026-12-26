from flask import Blueprint, render_template
from models.user_model import User
from models.upload_model import Upload
from utils.security import admin_required

admin_bp = Blueprint(
    "admin",
    __name__
)


@admin_bp.route("/admin")
@admin_required
def dashboard():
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
