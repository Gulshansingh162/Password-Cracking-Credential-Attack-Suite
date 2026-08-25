import itertools
import string

from security.password_hasher import verify_password


def brute_force_lab(
    password_hash,
    charset=string.digits,
    max_length=4
):

    attempts = 0

    for length in range(1, max_length + 1):

        for combination in itertools.product(charset, repeat=length):

            candidate = "".join(combination)

            attempts += 1

            if verify_password(password_hash, candidate):

                return {
                    "success": True,
                    "password": candidate,
                    "attempts": attempts
                }

    return {
        "success": False,
        "password": None,
        "attempts": attempts
    }