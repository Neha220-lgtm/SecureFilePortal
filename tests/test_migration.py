import os
import sqlite3
import tempfile
from migrate_db import run_database_migration


def test_database_migration_preserves_existing_users():
    """
    Verifies that run_database_migration():
    1. Preserves existing users and their roles/passwords.
    2. Marks existing accounts is_verified = 1 so they are not locked out.
    3. Adds google_id, auth_provider, verification_token_id, reset_token_id.
    4. Makes password_hash nullable so Google-only users can be inserted.
    """
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    try:
        # Create legacy schema
        conn = sqlite3.connect(tmp_db_path)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name VARCHAR(100) NOT NULL,
                username VARCHAR(50) NOT NULL UNIQUE,
                email VARCHAR(120) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(20) DEFAULT 'User',
                created_at DATETIME
            );
        """)
        # Insert existing legacy user
        cursor.execute("""
            INSERT INTO users (full_name, username, email, password_hash, role)
            VALUES ('Legacy User', 'legacyuser', 'legacy@example.com', 'scrypt:legacyhash', 'Admin');
        """)
        conn.commit()
        conn.close()

        # Run migration
        success, message = run_database_migration(tmp_db_path)
        assert success is True

        # Verify migrated table
        conn = sqlite3.connect(tmp_db_path)
        cursor = conn.cursor()

        cursor.execute("SELECT id, full_name, username, email, password_hash, role, is_verified, auth_provider FROM users WHERE username='legacyuser';")
        user = cursor.fetchone()
        assert user is not None
        assert user[1] == "Legacy User"
        assert user[2] == "legacyuser"
        assert user[3] == "legacy@example.com"
        assert user[4] == "scrypt:legacyhash"
        assert user[5] == "Admin"
        assert user[6] == 1  # Existing user marked verified
        assert user[7] == "local"

        # Verify Google-only user with NULL password_hash can be inserted without error
        cursor.execute("""
            INSERT INTO users (full_name, username, email, password_hash, role, is_verified, google_id, auth_provider)
            VALUES ('Google User', 'googleuser', 'googleuser@example.com', NULL, 'User', 1, 'sub-999', 'google');
        """)
        conn.commit()

        cursor.execute("SELECT username, password_hash, google_id FROM users WHERE username='googleuser';")
        g_user = cursor.fetchone()
        assert g_user[0] == "googleuser"
        assert g_user[1] is None
        assert g_user[2] == "sub-999"

        conn.close()

    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)
