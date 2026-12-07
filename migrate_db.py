import os
import sqlite3

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")


def run_database_migration(db_path=DB_PATH):
    """
    Safely migrates the SQLite database without deleting or recreating existing data.
    Ensures:
      - password_hash is nullable (for Google-only users)
      - is_verified is added and defaults existing users to True (1)
      - google_id, auth_provider, verification_token_id, reset_token_id are added
      - All existing users, uploads, activities, and quarantine records are preserved.
    """
    if not os.path.exists(db_path):
        # Database does not exist yet; db.create_all() will handle it
        return False, "Database file does not exist yet."

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    try:
        # Check if users table exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users';")
        if not cursor.fetchone():
            conn.close()
            return False, "Users table does not exist yet."

        # Get existing columns in 'users'
        cursor.execute("PRAGMA table_info(users);")
        columns = {row[1]: row for row in cursor.fetchall()}

        # Check if migration is needed
        needs_migration = (
            "is_verified" not in columns
            or "google_id" not in columns
            or "auth_provider" not in columns
            or "verification_token_id" not in columns
            or "reset_token_id" not in columns
            or columns["password_hash"][3] == 1  # 1 means NOT NULL
        )

        if not needs_migration:
            conn.close()
            return True, "Database is already up to date."

        print("[MIGRATION] Applying non-destructive database migration to users table...")

        cursor.execute("PRAGMA foreign_keys=OFF;")
        cursor.execute("BEGIN TRANSACTION;")

        # Create new table with updated schema
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name VARCHAR(100) NOT NULL,
                username VARCHAR(50) NOT NULL UNIQUE,
                email VARCHAR(120) NOT NULL UNIQUE,
                password_hash VARCHAR(255),
                role VARCHAR(20) NOT NULL DEFAULT 'User',
                is_verified BOOLEAN NOT NULL DEFAULT 0,
                google_id VARCHAR(100) UNIQUE,
                auth_provider VARCHAR(20) NOT NULL DEFAULT 'local',
                verification_token_id VARCHAR(64),
                reset_token_id VARCHAR(64),
                created_at DATETIME
            );
        """)

        # Copy existing data safely, preserving existing users
        # Existing users are marked is_verified=1 so their access is not disrupted
        existing_cols = list(columns.keys())
        has_is_verified = "is_verified" in existing_cols
        has_google_id = "google_id" in existing_cols
        has_auth_provider = "auth_provider" in existing_cols
        has_verif_token = "verification_token_id" in existing_cols
        has_reset_token = "reset_token_id" in existing_cols

        select_is_verified = "is_verified" if has_is_verified else "1"
        select_google_id = "google_id" if has_google_id else "NULL"
        select_auth_provider = "auth_provider" if has_auth_provider else "'local'"
        select_verif_token = "verification_token_id" if has_verif_token else "NULL"
        select_reset_token = "reset_token_id" if has_reset_token else "NULL"

        copy_sql = f"""
            INSERT INTO users_new (
                id, full_name, username, email, password_hash, role,
                is_verified, google_id, auth_provider,
                verification_token_id, reset_token_id, created_at
            )
            SELECT
                id, full_name, username, email, password_hash, role,
                {select_is_verified}, {select_google_id}, {select_auth_provider},
                {select_verif_token}, {select_reset_token}, created_at
            FROM users;
        """
        cursor.execute(copy_sql)

        # Drop old table and rename new table
        cursor.execute("DROP TABLE users;")
        cursor.execute("ALTER TABLE users_new RENAME TO users;")

        # Re-create unique indexes if needed
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username);")
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email);")
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_id ON users(google_id);")

        conn.commit()
        cursor.execute("PRAGMA foreign_keys=ON;")
        conn.close()

        print("[MIGRATION] Database migration completed successfully.")
        return True, "Migration completed successfully."

    except Exception as e:
        conn.rollback()
        conn.close()
        print(f"[MIGRATION ERROR] Failed to migrate database: {e}")
        return False, str(e)


if __name__ == "__main__":
    success, message = run_database_migration()
    print(f"Result: {message}")
