from security.password_hasher import verify_password


def dictionary_test(password_hash, candidates):
    """
    Controlled offline dictionary test.

    The hash must belong to the local training laboratory.
    No external service or account is contacted.
    """

    attempts = 0

    for candidate in candidates:

        candidate = candidate.strip()

        if not candidate:
            continue

        attempts += 1

        try:
            if verify_password(candidate, password_hash):

                return {
                    "success": True,
                    "password": candidate,
                    "attempts": attempts
                }

        except Exception:
            continue

    return {
        "success": False,
        "password": None,
        "attempts": attempts
    }