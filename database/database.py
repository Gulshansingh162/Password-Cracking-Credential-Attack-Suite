import sqlite3
from pathlib import Path


DATABASE_PATH = Path(__file__).resolve().parent / "sentinel.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = get_connection()

    # -------------------------------------------------
    # USERS
    # -------------------------------------------------

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE NOT NULL,

            password_hash TEXT NOT NULL,

            failed_attempts INTEGER DEFAULT 0,

            locked INTEGER DEFAULT 0,

            created_at DATETIME DEFAULT CURRENT_TIMESTAMP

        )
    """)


    # -------------------------------------------------
    # CREDENTIAL ATTACK LOGS
    # -------------------------------------------------

    connection.execute("""
        CREATE TABLE IF NOT EXISTS credential_logs (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT NOT NULL,

            success INTEGER NOT NULL,

            reason TEXT,

            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP

        )
    """)


    connection.commit()

    connection.close()


def add_user(username, password_hash):

    connection = get_connection()

    try:

        connection.execute(
            """
            INSERT INTO users
            (username, password_hash)
            VALUES (?, ?)
            """,
            (
                username,
                password_hash
            )
        )

        connection.commit()

        return True

    except sqlite3.IntegrityError:

        return False

    finally:

        connection.close()


def get_user(username):

    connection = get_connection()

    user = connection.execute(
        """
        SELECT *
        FROM users
        WHERE username = ?
        """,
        (username,)
    ).fetchone()

    connection.close()

    return user


def get_all_users():

    connection = get_connection()

    users = connection.execute(
        """
        SELECT
            id,
            username,
            failed_attempts,
            locked,
            created_at
        FROM users
        ORDER BY id
        """
    ).fetchall()

    connection.close()

    return users


def log_credential_attempt(
    username,
    success,
    reason
):

    connection = get_connection()

    connection.execute(
        """
        INSERT INTO credential_logs
        (username, success, reason)
        VALUES (?, ?, ?)
        """,
        (
            username,
            int(success),
            reason
        )
    )

    connection.commit()

    connection.close()


def get_credential_logs():

    connection = get_connection()

    logs = connection.execute(
        """
        SELECT *
        FROM credential_logs
        ORDER BY id DESC
        LIMIT 100
        """
    ).fetchall()

    connection.close()

    return logs

def get_credential_statistics():

    connection = get_connection()


    total = connection.execute(
        """
        SELECT COUNT(*) AS count
        FROM credential_logs
        """
    ).fetchone()["count"]


    successful = connection.execute(
        """
        SELECT COUNT(*) AS count
        FROM credential_logs
        WHERE success = 1
        """
    ).fetchone()["count"]


    failed = connection.execute(
        """
        SELECT COUNT(*) AS count
        FROM credential_logs
        WHERE success = 0
        """
    ).fetchone()["count"]


    connection.close()


    return {

        "total": total,

        "successful": successful,

        "failed": failed

    }