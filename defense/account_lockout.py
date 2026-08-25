MAX_FAILED_ATTEMPTS = 5


def record_failed_attempt(user):
    user["failed_attempts"] += 1

    if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
        user["locked"] = True

    return user


def reset_failed_attempts(user):
    user["failed_attempts"] = 0
    return user