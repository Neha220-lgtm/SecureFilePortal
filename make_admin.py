import sys
from app import app
from models.user_model import User
from extensions import db


def promote_user(identifier: str):
    with app.app_context():
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        if user:
            user.role = "Admin"
            db.session.commit()
            print(f"User '{user.username}' is now Admin.")
        else:
            print(f"User '{identifier}' not found.")


if __name__ == "__main__":
    if len(sys.argv) < 2 or not sys.argv[1].strip():
        print("Usage: python make_admin.py <username_or_email>")
        sys.exit(1)
    promote_user(sys.argv[1].strip())
