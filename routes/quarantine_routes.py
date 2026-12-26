import os
from flask import (
    Blueprint,
    render_template,
    send_file,
    current_app,
    abort,
    make_response
)
from flask_login import (
    login_required,
    current_user
)

from extensions import db
from models.quarantine_model import Quarantine
from services.upload_service import UploadService
from utils.security import is_admin_user

quarantine_bp = Blueprint(
    "quarantine",
    __name__
)


@quarantine_bp.route("/quarantine")
@login_required
def quarantine():
    if is_admin_user(current_user):
        files = (
            Quarantine.query
            .order_by(Quarantine.quarantined_at.desc())
            .all()
        )
    else:
        files = (
            Quarantine.query
            .filter_by(user_id=current_user.id)
            .order_by(Quarantine.quarantined_at.desc())
            .all()
        )

    return render_template(
        "quarantine.html",
        files=files
    )


@quarantine_bp.route("/quarantine/view/<int:quarantine_id>")
@login_required
def view_quarantine(quarantine_id):
    item = db.get_or_404(Quarantine, quarantine_id)

    if not is_admin_user(current_user) and item.user_id != current_user.id:
        return "Access Denied", 403

    if not item.upload:
        abort(404)

    filepath = UploadService.safe_resolve_path(
        current_app.config["QUARANTINE_FOLDER"],
        item.upload.stored_filename
    )

    if not filepath or not os.path.exists(filepath):
        abort(404)

    # Force download as attachment so quarantined files can never execute in the browser
    response = make_response(
        send_file(
            filepath,
            as_attachment=True,
            download_name=item.upload.original_filename
        )
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "sandbox"
    return response
