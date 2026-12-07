from flask import Blueprint, render_template

from flask_login import (
    login_required,
    current_user
)

from models.upload_model import Upload


history_bp = Blueprint(
    "history",
    __name__
)


@history_bp.route("/history")
@login_required
def history():

    uploads = Upload.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Upload.upload_time.desc()
    ).all()

    return render_template(
        "history.html",
        uploads=uploads
    )