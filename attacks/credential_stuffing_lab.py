from security.password_hasher import verify_password


def test_credential(
    username,
    password,
    user
):

    if user is None:

        return {
            "success": False,
            "reason": "Unknown laboratory user"
        }


    if user["locked"]:

        return {
            "success": False,
            "reason": "Account is locked"
        }


    valid = verify_password(
        password,
        user["password_hash"]
    )


    if valid:

        return {
            "success": True,
            "reason": "Valid laboratory credentials"
        }


    return {
        "success": False,
        "reason": "Invalid password"
    }


def run_credential_simulation(
    credentials,
    get_user_function
):

    results = []

    for item in credentials:

        username = item.get(
            "username",
            ""
        ).strip()

        password = item.get(
            "password",
            ""
        )


        if not username:

            continue


        user = get_user_function(
            username
        )


        result = test_credential(
            username,
            password,
            user
        )


        results.append({

            "username": username,

            "success":
                result["success"],

            "reason":
                result["reason"]

        })


    return results