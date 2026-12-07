from flask import Blueprint, request, jsonify
from models.upload_model import Upload
from flask_jwt_extended import (
    create_access_token,
    jwt_required,
    get_jwt_identity
)
from werkzeug.security import check_password_hash

from extensions import db, limiter
from models.user_model import User

api_bp = Blueprint(
    "api",
    __name__
)


@api_bp.route("/api/login", methods=["POST"])
@limiter.limit("10 per minute")
def api_login():
    data = request.get_json(silent=True)

    if not data:
        return jsonify({"message": "JSON data required"}), 400

    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"message": "Username and password required"}), 400

    user = User.query.filter_by(username=username).first()

    if not user or not user.password_hash:
        return jsonify({"message": "Invalid username or password"}), 401

    if not check_password_hash(user.password_hash, password):
        return jsonify({"message": "Invalid username or password"}), 401

    access_token = create_access_token(
        identity=str(user.id),
        additional_claims={
            "username": user.username,
            "role": user.role
        }
    )

    return jsonify(access_token=access_token)


@api_bp.route("/api/profile", methods=["GET"])
@jwt_required()
def profile():
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)

    if not user:
        return jsonify({"message": "User not found"}), 404

    return jsonify({
        "id": user.id,
        "full_name": user.full_name,
        "username": user.username,
        "email": user.email,
        "role": user.role
    })


@api_bp.route("/api/uploads", methods=["GET"])
@jwt_required()
def uploads():
    user_id = int(get_jwt_identity())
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
