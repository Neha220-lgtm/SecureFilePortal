import os
import time

from flask import (
    Blueprint,
    render_template,
    request,
    flash,
    redirect,
    url_for,
    current_app,
    send_file
)
from flask_login import (
    login_required,
    current_user
)

from extensions import db, limiter
from models.upload_model import Upload
from models.quarantine_model import Quarantine
from services.upload_service import UploadService
from services.malware_service import MalwareService
from services.activity_service import ActivityService
from services.virustotal_service import VirusTotalService
from utils.report_generator import ReportGenerator
from utils.security import is_admin_user


upload_bp = Blueprint(
    "upload",
    __name__
)


@upload_bp.route("/upload", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per hour", methods=["POST"])
def upload_page():
    if request.method == "POST":
        # Check if file exists
        if "file" not in request.files:
            flash("No file selected.", "warning")
            return redirect(request.url)

        file = request.files["file"]

        # Empty filename
        if not file.filename or file.filename.strip() == "":
            flash("Please select a file.", "warning")
            return redirect(request.url)

        # Validate Extension
        if not UploadService.allowed_file(file.filename):
            flash("Invalid file type. Allowed types: PDF, DOC, DOCX, TXT, JPG, JPEG, PNG.", "danger")
            return redirect(request.url)

        # Enforce total storage quota for public deployment safety
        max_storage = current_app.config.get("MAX_TOTAL_STORAGE_BYTES", 500 * 1024 * 1024)
        if UploadService.get_total_storage_usage() >= max_storage:
            flash("Portal storage limit reached. Please contact an administrator.", "danger")
            return redirect(request.url)

        # Save File
        filepath, stored_filename = UploadService.save_file(
            file,
            current_user.id
        )

        # Generate SHA256
        sha256 = UploadService.generate_sha256(filepath)

        # VirusTotal Scan (hash lookup first, then upload if unknown and key is configured)
        vt_result = VirusTotalService.scan(sha256)

        if not vt_result.get("found") and VirusTotalService._get_api_key():
            upload_result = VirusTotalService.upload_file(filepath)
            if upload_result.get("success") and upload_result.get("analysis_id"):
                for _ in range(3):
                    time.sleep(2)
                    vt_poll = VirusTotalService.get_analysis(upload_result["analysis_id"])
                    if vt_poll.get("success"):
                        vt_result = vt_poll
                        break

        # MIME Type & File Size
        mime = UploadService.get_mime_type(filepath)
        size = UploadService.get_file_size(filepath)

        # Local Malware & Heuristic Scan (+ VT verdict if available)
        scan_result = MalwareService.scan(
            filepath,
            file.filename,
            vt_result=vt_result
        )

        # Save Upload Record
        upload = Upload(
            user_id=current_user.id,
            original_filename=file.filename,
            stored_filename=stored_filename,
            file_size=size,
            mime_type=mime,
            sha256_hash=sha256,
            status="Scanned",
            risk_level=scan_result["risk"],
            threat_score=scan_result["score"],
            scan_details="\n".join(scan_result["reasons"]),
            mitre_attack="\n".join(scan_result["mitre_attack"]),
        )

        db.session.add(upload)
        db.session.commit()

        # Save VirusTotal Results
        if vt_result.get("success"):
            upload.vt_found = True
            upload.vt_malicious = vt_result.get("malicious", 0)
            upload.vt_suspicious = vt_result.get("suspicious", 0)
            upload.vt_undetected = vt_result.get("undetected", 0)
            upload.vt_harmless = vt_result.get("harmless", 0)
            db.session.commit()

        # Quarantine Suspicious Files
        if scan_result["risk"] == "Suspicious":
            UploadService.move_to_quarantine(filepath)

            quarantine = Quarantine(
                upload_id=upload.id,
                user_id=current_user.id,
                reason="\n".join(scan_result["reasons"])
            )

            db.session.add(quarantine)
            db.session.commit()

        # Activity Log
        ActivityService.log(
            current_user.id,
            "Upload",
            f"Uploaded file: {upload.original_filename}"
        )

        flash("File uploaded and scanned successfully!", "success")

        return redirect(
            url_for(
                "upload.analysis",
                upload_id=upload.id
            )
        )

    return render_template("upload.html")


@upload_bp.route("/analysis/<int:upload_id>")
@login_required
def analysis(upload_id):
    upload = db.session.get(Upload, upload_id)
    if not upload:
        flash("Upload record not found.", "warning")
        return redirect(url_for("dashboard.dashboard"))

    if upload.user_id != current_user.id and not is_admin_user(current_user):
        flash("Unauthorized access.", "danger")
        return redirect(url_for("dashboard.dashboard"))

    return render_template(
        "analysis.html",
        upload=upload
    )


@upload_bp.route("/report/<int:upload_id>")
@login_required
def report(upload_id):
    upload = db.session.get(Upload, upload_id)
    if not upload:
        flash("Upload record not found.", "warning")
        return redirect(url_for("dashboard.dashboard"))

    if upload.user_id != current_user.id and not is_admin_user(current_user):
        flash("Unauthorized access.", "danger")
        return redirect(url_for("dashboard.dashboard"))

    return render_template(
        "report.html",
        upload=upload
    )


@upload_bp.route("/download-report/<int:upload_id>")
@login_required
def download_report(upload_id):
    upload = db.session.get(Upload, upload_id)
    if not upload:
        flash("Upload record not found.", "warning")
        return redirect(url_for("dashboard.dashboard"))

    if upload.user_id != current_user.id and not is_admin_user(current_user):
        flash("Unauthorized access.", "danger")
        return redirect(url_for("dashboard.dashboard"))

    pdf_path = ReportGenerator.generate(upload)

    ActivityService.log(
        current_user.id,
        "Download Report",
        f"Downloaded report for {upload.original_filename}"
    )

    return send_file(
        pdf_path,
        as_attachment=True,
        download_name=f"Scan_Report_{os.path.splitext(upload.original_filename)[0]}.pdf",
        mimetype="application/pdf"
    )
