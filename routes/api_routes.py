from flask import Blueprint, jsonify
from flask_jwt_extended import (
    jwt_required,
    get_jwt_identity
)

from extensions import db, limiter
from models.user_model import User
from models.upload_model import Upload
from utils.security import is_admin_user

api_bp = Blueprint(
    "api",
    __name__
)


@api_bp.route("/api/login", methods=["POST"])
@limiter.limit("10 per minute")
def api_login():
    # Password-based login is disabled; Google OIDC is the sole authentication mechanism
    return jsonify({
        "message": "Password-based authentication is disabled. Please sign in with Google."
    }), 403


@api_bp.route("/api/profile", methods=["GET"])
@jwt_required()
def profile():
    try:
        user_id = int(get_jwt_identity())
    except (TypeError, ValueError):
        return jsonify({"message": "Invalid token identity"}), 401

    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"message": "User not found"}), 404

    effective_admin = is_admin_user(user)
    return jsonify({
        "id": user.id,
        "full_name": user.full_name,
        "username": user.username,
        "email": user.email,
        "role": "Admin" if effective_admin else "User",
        "is_admin": effective_admin
    })


@api_bp.route("/api/uploads", methods=["GET"])
@jwt_required()
def uploads():
    try:
        user_id = int(get_jwt_identity())
    except (TypeError, ValueError):
        return jsonify({"message": "Invalid token identity"}), 401

    files = Upload.query.filter_by(user_id=user_id).all()

    result = []
    for file in files:
        result.append({
            "id": file.id,
            "filename": file.original_filename,
            "risk": file.risk_level,
            "status": file.status,
            "uploaded_at": file.upload_time.strftime("%d-%m-%Y %H:%M")
        })

    return jsonify(result)


@api_bp.route("/api/admin/summary", methods=["GET"])
@jwt_required()
def admin_summary():
    """
    Protected administrative API endpoint.
    Enforces server-side allowlist + Google OIDC identity verification via DB lookup,
    ignoring any untrusted role claims.
    """
    try:
        user_id = int(get_jwt_identity())
    except (TypeError, ValueError):
        return jsonify({"message": "Invalid token identity"}), 401

    user = db.session.get(User, user_id)
    if not is_admin_user(user):
        return jsonify({"message": "Access Denied"}), 403

    return jsonify({
        "total_users": User.query.count(),
        "total_uploads": Upload.query.count(),
        "suspicious_uploads": Upload.query.filter_by(risk_level="Suspicious").count()
    })
