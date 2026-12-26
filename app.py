import os
from flask import Flask, jsonify
from flask_login import current_user
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from extensions import db, login_manager, jwt, csrf, limiter, oauth
from migrate_db import run_database_migration
from utils.security import is_admin_user


def _validate_production_config(app):
    """Fail fast in production if insecure fallback secrets are still active."""
    if not app.config.get("IS_PRODUCTION"):
        return

    insecure_prefixes = ("dev-insecure", "replace_with")
    for key in ("SECRET_KEY", "JWT_SECRET_KEY"):
        val = (app.config.get(key) or "").strip()
        if not val or val.startswith(insecure_prefixes) or len(val) < 16:
            raise RuntimeError(
                f"Production security error: {key} must be set to a strong secret in environment variables."
            )


def create_app(config_class=Config):
    """
    Application factory pattern.
    Configures extensions, blueprints, proxy headers, security headers, and migrations.
    """
    app = Flask(__name__)
    app.config.from_object(config_class)

    _validate_production_config(app)

    # Trust reverse proxy headers (X-Forwarded-Proto, X-Forwarded-For, X-Forwarded-Host)
    # Essential for HTTPS Google OAuth callback URLs behind Render / Railway / Nginx
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    # Ensure persistent data, upload, quarantine, and reports folders exist
    for folder in (
        app.config.get("DATA_DIR"),
        app.config.get("UPLOAD_FOLDER"),
        app.config.get("QUARANTINE_FOLDER"),
        app.config.get("REPORTS_FOLDER"),
    ):
        if folder:
            os.makedirs(folder, exist_ok=True)

    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    jwt.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    oauth.init_app(app)

    # Import models
    from models.user_model import User
    from models.upload_model import Upload
    from models.activity_model import Activity
    from models.quarantine_model import Quarantine

    # Import Blueprints
    from routes.auth_routes import auth_bp
    from routes.dashboard_routes import dashboard_bp
    from routes.upload_routes import upload_bp
    from routes.history_routes import history_bp
    from routes.logs_routes import logs_bp
    from routes.quarantine_routes import quarantine_bp
    from routes.admin_routes import admin_bp
    from routes.admin_users_routes import admin_users_bp
    from routes.admin_files_routes import admin_files_bp
    from routes.api_routes import api_bp

    # Exempt API blueprint from CSRF (APIs use JWT bearer tokens)
    csrf.exempt(api_bp)

    # Register Blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(upload_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(logs_bp)
    app.register_blueprint(quarantine_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(admin_users_bp)
    app.register_blueprint(admin_files_bp)
    app.register_blueprint(api_bp)

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    @app.context_processor
    def inject_auth_context():
        return {
            "is_admin": is_admin_user(current_user),
            "admin_emails": app.config.get("ADMIN_EMAILS", frozenset())
        }

    # Health check endpoint for PaaS / uptime monitors
    @app.route("/health")
    @limiter.exempt
    def health():
        return jsonify({"status": "ok"}), 200

    # Security Response Headers Middleware
    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-XSS-Protection", "1; mode=block")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if app.config.get("IS_PRODUCTION"):
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains"
            )
        return response

    # Ensure database schema & non-destructive SQLite migration run on app startup (including Gunicorn)
    if not app.config.get("TESTING"):
        with app.app_context():
            db_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
            if db_uri.startswith("sqlite:///") and ":memory:" not in db_uri:
                sqlite_path = db_uri.replace("sqlite:///", "", 1)
                run_database_migration(sqlite_path)
            db.create_all()

    return app


# Create default application instance (used by Gunicorn: `gunicorn app:app`)
app = create_app()

if __name__ == "__main__":
    # Never enable debug mode in production
    is_debug = not app.config.get("IS_PRODUCTION") and app.config.get("FLASK_ENV") == "development"
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=is_debug)
