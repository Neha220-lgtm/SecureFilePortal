from datetime import datetime

from extensions import db


class Quarantine(db.Model):

    __tablename__ = "quarantine"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    upload_id = db.Column(
        db.Integer,
        db.ForeignKey("uploads.id"),
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    reason = db.Column(
        db.Text,
        nullable=False
    )

    quarantined_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    upload = db.relationship(
        "Upload",
        backref="quarantine_record"
    )