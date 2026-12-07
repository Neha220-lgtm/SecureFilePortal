from datetime import datetime

from extensions import db


class Upload(db.Model):
    __tablename__ = "uploads"

    id = db.Column(db.Integer, primary_key=True)

    # Owner
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    # Original filename
    original_filename = db.Column(
        db.String(255),
        nullable=False
    )

    # Stored filename
    stored_filename = db.Column(
        db.String(255),
        nullable=False
    )

    # File information
    file_size = db.Column(
        db.Integer,
        nullable=False
    )

    mime_type = db.Column(
        db.String(100),
        nullable=False
    )

    sha256_hash = db.Column(
        db.String(64),
        nullable=False
    )

    # Scan Status
    status = db.Column(
    db.String(20),
    default="Pending"
)

    risk_level = db.Column(
        db.String(20),
        default="Unknown"
    )

    threat_score = db.Column(
        db.Integer,
        default=0
    )

    scan_details = db.Column(
        db.Text
    )

    mitre_attack = db.Column(
        db.Text
    )

    upload_time = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    # VirusTotal
    vt_found = db.Column(
        db.Boolean,
        default=False
    )

    vt_malicious = db.Column(
        db.Integer,
        default=0
    )

    vt_suspicious = db.Column(
        db.Integer,
        default=0
    )

    vt_undetected = db.Column(
        db.Integer,
        default=0
    )

    vt_harmless = db.Column(
        db.Integer,
        default=0
    )

    user = db.relationship(
         "User",
        backref="uploads"
    )

    def __repr__(self):
        return f"<Upload {self.original_filename}>"