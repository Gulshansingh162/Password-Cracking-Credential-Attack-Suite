from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError


password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1
)


def hash_password(password):
    return password_hasher.hash(password)


def verify_password(password, password_hash):

    try:

        return password_hasher.verify(
            password_hash,
            password
        )

    except (VerifyMismatchError, VerificationError):

        return False