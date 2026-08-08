import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = Path(__file__).resolve().parent / "auth.db"


class AuthDB:
    def __init__(self):
        self._init_db()

    def _connect(self):
        return sqlite3.connect(DB_PATH)

    def _init_db(self):
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL
                )
                """
            )
            conn.commit()

            # Create default admin if not exists
            cur = conn.execute("SELECT COUNT(*) FROM users")
            count = cur.fetchone()[0]

            if count == 0:
                conn.execute(
                    "INSERT INTO users VALUES (?, ?, ?)",
                    (
                        "admin",
                        generate_password_hash("admin123"),
                        "admin",
                    ),
                )
                conn.execute(
                    "INSERT INTO users VALUES (?, ?, ?)",
                    (
                        "viewer",
                        generate_password_hash("viewer123"),
                        "viewer",
                    ),
                )
                conn.commit()

    def authenticate(self, username: str, password: str):
        with self._connect() as conn:
            cur = conn.execute(
                "SELECT password_hash, role FROM users WHERE username = ?",
                (username,),
            )
            row = cur.fetchone()

        if not row:
            return None

        password_hash, role = row
        if check_password_hash(password_hash, password):
            return role
        return None
