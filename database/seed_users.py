import sys
from pathlib import Path
DATABASE_PATH = (
    Path(__file__).resolve().parent
    / "sentinel.db"
)


# Add the project root to Python's module search path.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from database.database import (
    initialize_database,
    add_user
)

from security.password_hasher import (
    hash_password
)


def seed_users():

    print("Initializing database...")

    initialize_database()

    print("Creating laboratory accounts...")
    print()


    test_users = [

        (
            "alice",
            "AliceLab123!"
        ),

        (
            "bob",
            "BobLab456!"
        ),

        (
            "charlie",
            "CharlieLab789!"
        ),

        (
            "student",
            "StudentLab123!"
        )

    ]


    for username, password in test_users:

        password_hash = hash_password(
            password
        )


        created = add_user(
            username,
            password_hash
        )


        if created:

            print(
                f"[+] Created lab account: {username}"
            )

        else:

            print(
                f"[*] Account already exists: {username}"
            )


    print()
    print("Database seeding completed.")


if __name__ == "__main__":

    seed_users()