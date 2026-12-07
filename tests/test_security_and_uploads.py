import io
import pytest

from app import create_app
from extensions import db
from models.upload_model import Upload
from models.quarantine_model import Quarantine
from tests.conftest import TestConfig


def test_safe_file_upload_and_scan(client, app, test_user):
    """
    Uploading a clean .txt file marks it as Safe and stores it outside static/.
    """
    with client.session_transaction() as sess:
        sess["_user_id"] = str(test_user.id)
        sess["_fresh"] = True

    data = {
        "file": (io.BytesIO(b"Hello clean portfolio document"), "notes.txt")
    }
    res = client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=True)
    assert res.status_code == 200

    with app.app_context():
        upload = Upload.query.filter_by(original_filename="notes.txt").first()
        assert upload is not None
        assert upload.risk_level == "Safe"
        assert Quarantine.query.filter_by(upload_id=upload.id).first() is None


def test_suspicious_file_quarantined_and_served_as_sandboxed_attachment(client, app, test_user):
    """
    A file triggering malware heuristics (e.g. suspicious keyword) is quarantined
    and served strictly with Content-Disposition: attachment + nosniff + sandbox CSP.
    """
    with client.session_transaction() as sess:
        sess["_user_id"] = str(test_user.id)
        sess["_fresh"] = True

    data = {
        "file": (io.BytesIO(b"suspicious content"), "trojan_sample.txt")
    }
    res = client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=True)
    assert res.status_code == 200

    with app.app_context():
        upload = Upload.query.filter_by(original_filename="trojan_sample.txt").first()
        assert upload is not None
        assert upload.risk_level == "Suspicious"
        q_item = Quarantine.query.filter_by(upload_id=upload.id).first()
        assert q_item is not None
        q_id = q_item.id

    dl = client.get(f"/quarantine/view/{q_id}")
    assert dl.status_code == 200
    assert "attachment" in dl.headers.get("Content-Disposition", "").lower()
    assert dl.headers.get("X-Content-Type-Options") == "nosniff"
    assert dl.headers.get("Content-Security-Policy") == "sandbox"


def test_disallowed_file_extension_blocked(client, test_user):
    """
    Executable or disallowed file extensions (e.g. .exe, .html, .py) must be rejected.
    """
    with client.session_transaction() as sess:
        sess["_user_id"] = str(test_user.id)
        sess["_fresh"] = True

    for fname in ("malware.exe", "xss.html", "script.py"):
        res = client.post(
            "/upload",
            data={"file": (io.BytesIO(b"test"), fname)},
            content_type="multipart/form-data",
            follow_redirects=True
        )
        assert res.status_code == 200
        assert b"Invalid file type" in res.data


def test_production_config_rejects_default_secrets():
    """
    In production mode, app factory must refuse insecure placeholder/dev secrets.
    """
    class InsecureProdConfig(TestConfig):
        IS_PRODUCTION = True
        FLASK_ENV = "production"
        SECRET_KEY = "dev-insecure-secret-key-change-in-production"

    with pytest.raises(RuntimeError, match="Production security error"):
        create_app(InsecureProdConfig)
