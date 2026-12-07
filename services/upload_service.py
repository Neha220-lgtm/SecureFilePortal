import os
import shutil
import uuid
import hashlib
import mimetypes

from werkzeug.utils import secure_filename
from flask import current_app


class UploadService:

    ALLOWED_EXTENSIONS = {
        "pdf",
        "doc",
        "docx",
        "txt",
        "jpg",
        "jpeg",
        "png"
    }

    @staticmethod
    def allowed_file(filename):
        if not filename or "." not in filename:
            return False

        extension = filename.rsplit(".", 1)[1].lower()
        return extension in UploadService.ALLOWED_EXTENSIONS

    @staticmethod
    def get_total_storage_usage():
        """Returns total bytes currently stored across uploads and quarantine folders."""
        total = 0
        for key in ("UPLOAD_FOLDER", "QUARANTINE_FOLDER"):
            folder = current_app.config.get(key)
            if folder and os.path.isdir(folder):
                for entry in os.scandir(folder):
                    if entry.is_file() and not entry.name.startswith("."):
                        total += entry.stat().st_size
        return total

    @staticmethod
    def save_file(file, user_id):
        original_ext = ""
        if file.filename and "." in file.filename:
            original_ext = "." + file.filename.rsplit(".", 1)[1].lower()

        filename = secure_filename(file.filename or "")
        if not filename:
            filename = f"uploaded_file{original_ext}"

        unique_filename = f"{uuid.uuid4()}_{filename}"
        upload_folder = current_app.config["UPLOAD_FOLDER"]
        os.makedirs(upload_folder, exist_ok=True)

        filepath = os.path.join(upload_folder, unique_filename)
        file.save(filepath)

        return filepath, unique_filename

    @staticmethod
    def safe_resolve_path(folder, stored_filename):
        """Prevents path traversal when resolving stored file paths."""
        if not folder or not stored_filename:
            return None
        base_dir = os.path.realpath(folder)
        target = os.path.realpath(os.path.join(base_dir, os.path.basename(stored_filename)))
        if os.path.commonpath([base_dir, target]) != base_dir:
            return None
        return target

    @staticmethod
    def generate_sha256(filepath):
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(4096)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def get_mime_type(filepath):
        mime_type, _ = mimetypes.guess_type(filepath)
        return mime_type or "application/octet-stream"

    @staticmethod
    def get_file_size(filepath):
        return os.path.getsize(filepath)

    @staticmethod
    def move_to_quarantine(filepath):
        quarantine_folder = current_app.config["QUARANTINE_FOLDER"]
        os.makedirs(quarantine_folder, exist_ok=True)

        filename = os.path.basename(filepath)
        new_path = os.path.join(quarantine_folder, filename)

        shutil.move(filepath, new_path)
        return new_path
