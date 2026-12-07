from flask import Blueprint, render_template
from flask_login import login_required, current_user

from models.activity_model import Activity


logs_bp = Blueprint(
    "logs",
    __name__
)


@logs_bp.route("/logs")
@login_required
def logs():

    activities = (
        Activity.query
        .filter_by(user_id=current_user.id)
        .order_by(Activity.timestamp.desc())
        .all()
    )

    return render_template(
        "logs.html",
        activities=activities
    )