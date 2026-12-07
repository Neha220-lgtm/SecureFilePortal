from flask import Blueprint, render_template
from flask_login import login_required, current_user
from models.upload_model import Upload
from models.activity_model import Activity

dashboard_bp = Blueprint(
    "dashboard",
    __name__
)

@dashboard_bp.route("/dashboard")
@login_required
def dashboard():
    total_files = Upload.query.filter_by(
    user_id=current_user.id
    ).count()
    safe_files = Upload.query.filter_by(
    user_id=current_user.id,
    risk_level="Safe"
    ).count()
    suspicious_files = Upload.query.filter_by(
    user_id=current_user.id,
    risk_level="Suspicious"
    ).count()


    recent_activity = (
        Activity.query
        .filter_by(user_id=current_user.id)
        .order_by(Activity.id.desc())
        .limit(5)
        .all()
    )
    recent_uploads = (
        Upload.query
        .filter_by(user_id=current_user.id)
        .order_by(Upload.id.desc())
        .limit(5)
        .all()
    )
    
    return render_template(
    "dashboard.html",
    user=current_user,
    total_files=total_files,
    safe_files=safe_files,
    suspicious_files=suspicious_files,
    recent_activity=recent_activity,
    recent_uploads=recent_uploads,
)