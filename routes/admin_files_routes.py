import os
from flask import (
    Blueprint,
    render_template,
    redirect,
    url_for,
    request,
    current_app,
    send_file,
    make_response
)
from flask_login import login_required, current_user

from extensions import db
from models.upload_model import Upload
from models.quarantine_model import Quarantine
from services.upload_service import UploadService

admin_files_bp = Blueprint(
    "admin_files",
    __name__
)


@admin_files_bp.route("/admin/files")
@login_required
def files():
    if current_user.role != "Admin":
        return "Access Denied", 403

    filter_type = request.args.get("filter", "all")
    search = request.args.get("search", "").strip()

    query = Upload.query

    if filter_type == "safe":
        query = query.filter_by(risk_level="Safe")
    elif filter_type == "suspicious":
        query = query.filter_by(risk_level="Suspicious")

    if search:
        query = query.filter(
            Upload.original_filename.ilike(f"%{search}%")
        )

    uploads = (
        query
        .order_by(Upload.upload_time.desc())
        .all()
    )

    return render_template(
        "admin_files.html",
        uploads=uploads,
        filter_type=filter_type,
        search=search
    )


@admin_files_bp.route("/admin/files/view/<int:file_id>")
@login_required
def view_file(file_id):
    if current_user.role != "Admin":
        return "Access Denied", 403

    file = db.get_or_404(Upload, file_id)

    upload_dir = current_app.config["UPLOAD_FOLDER"]
    quarantine_dir = current_app.config["QUARANTINE_FOLDER"]

    upload_path = UploadService.safe_resolve_path(upload_dir, file.stored_filename)
    quarantine_path = UploadService.safe_resolve_path(quarantine_dir, file.stored_filename)

    target_path = None
    if upload_path and os.path.exists(upload_path):
        target_path = upload_path
    elif quarantine_path and os.path.exists(quarantine_path):
        target_path = quarantine_path

    if not target_path:
        return "File not found", 404

    # Force download as attachment to prevent browser script execution / XSS
    response = make_response(
        send_file(
            target_path,
            as_attachment=True,
            download_name=file.original_filename
        )
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "sandbox"
    return response


@admin_files_bp.route("/admin/files/delete/<int:file_id>")
@login_required
def delete_file(file_id):
    if current_user.role != "Admin":
        return "Access Denied", 403

    file = db.get_or_404(Upload, file_id)

    # Delete quarantine record first (if any)
    quarantine = Quarantine.query.filter_by(upload_id=file.id).first()
    if quarantine:
        db.session.delete(quarantine)

    # Delete physical file safely
    upload_path = UploadService.safe_resolve_path(
        current_app.config["UPLOAD_FOLDER"],
        file.stored_filename
    )
    quarantine_path = UploadService.safe_resolve_path(
        current_app.config["QUARANTINE_FOLDER"],
        file.stored_filename
    )

    if upload_path and os.path.exists(upload_path):
        os.remove(upload_path)
    elif quarantine_path and os.path.exists(quarantine_path):
        os.remove(quarantine_path)

    # Delete upload record
    db.session.delete(file)
    db.session.commit()

    return redirect(url_for("admin_files.files"))
