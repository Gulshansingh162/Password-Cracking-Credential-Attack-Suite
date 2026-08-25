from flask import (
    Flask,
    render_template,
    jsonify,
    request
)

from attacks.attack_detector import (
    run_attack_detection
)


from security.password_hasher import (
    hash_password
)


from security.password_analyzer import (
    analyze_password
)


from attacks.dictionary_lab import (
    dictionary_test
)


from attacks.credential_stuffing_lab import (
    run_credential_simulation
)


from database.database import (
    initialize_database,
    get_user,
    get_all_users,
    log_credential_attempt,
    get_credential_logs,
    get_credential_statistics
)


app = Flask(__name__)


# =====================================================
# DATABASE INITIALIZATION
# =====================================================

initialize_database()


# =====================================================
# DASHBOARD
# =====================================================

@app.route("/")
def index():

    return render_template(
        "index.html"
    )

@app.route("/attack-detection")
def attack_detection():

    return render_template(
        "attack_detection.html"
    )


# =====================================================
# PASSWORD ANALYZER
# =====================================================

@app.route("/password")
def password():

    return render_template(
        "password.html"
    )


@app.route(
    "/api/password/analyze",
    methods=["POST"]
)

@app.route(
    "/api/attack-detection",
    methods=["POST"]
)
def attack_detection_api():

    data = request.get_json(
        silent=True
    ) or {}


    events = data.get(
        "events",
        []
    )


    if not isinstance(
        events,
        list
    ):

        return jsonify({

            "error":
                "Events must be a list."

        }), 400


    if len(events) > 500:

        return jsonify({

            "error":
                "Maximum 500 laboratory "
                "events allowed."

        }), 400


    try:

        result = run_attack_detection(
            events
        )

    except ValueError as error:

        return jsonify({

            "error":
                str(error)

        }), 400


    return jsonify(
        result
    )

@app.route(
    "/api/attack-detection/logs",
    methods=["GET"]
)
def attack_detection_logs():

    logs = get_credential_logs()


    events = []


    for log in logs:

        username = log["username"]

        success = bool(
            log["success"]
        )

        reason = (
            log["reason"]
            or ""
        )


        if "unknown" in reason.lower():

            event_type = "UNKNOWN_USER"

        elif success:

            event_type = "SUCCESSFUL_LOGIN"

        else:

            event_type = "FAILED_LOGIN"


        events.append({

            "username":
                username,

            "success":
                success,

            "event_type":
                event_type,

            "reason":
                reason,

            "timestamp":
                log["timestamp"]

        })


    result = run_attack_detection(
        events
    )


    result["events_analyzed"] = (
        len(events)
    )


    return jsonify(
        result
    )

def password_analyze():

    data = request.get_json(
        silent=True
    ) or {}


    password_value = data.get(
        "password",
        ""
    )


    if not password_value:

        return jsonify({
            "error":
                "Password is required."
        }), 400


    result = analyze_password(
        password_value
    )


    return jsonify(result)


# =====================================================
# OFFLINE HASH LAB
# =====================================================

@app.route("/hash-lab")
def hash_lab():

    return render_template(
        "hash_lab.html"
    )


@app.route(
    "/api/hash/generate",
    methods=["POST"]
)
def generate_hash():

    data = request.get_json(
        silent=True
    ) or {}


    password_value = data.get(
        "password",
        ""
    )


    if not password_value:

        return jsonify({
            "error":
                "Password is required."
        }), 400


    generated_hash = hash_password(
        password_value
    )


    return jsonify({

        "algorithm":
            "Argon2id",

        "hash":
            generated_hash

    })


@app.route(
    "/api/hash/dictionary-test",
    methods=["POST"]
)
def dictionary_attack():

    data = request.get_json(
        silent=True
    ) or {}


    password_hash = data.get(
        "password_hash",
        ""
    )


    candidates = data.get(
        "candidates",
        []
    )


    if not password_hash:

        return jsonify({
            "error":
                "Laboratory hash is required."
        }), 400


    if not isinstance(
        candidates,
        list
    ):

        return jsonify({
            "error":
                "Candidates must be a list."
        }), 400


    if len(candidates) > 100:

        return jsonify({
            "error":
                "Maximum 100 candidates allowed."
        }), 400


    result = dictionary_test(
        password_hash,
        candidates
    )


    return jsonify(result)


# =====================================================
# CREDENTIAL SIMULATOR
# =====================================================

@app.route("/credential-lab")
def credential_lab():

    return render_template(
        "credential_lab.html"
    )


@app.route(
    "/api/credential/users",
    methods=["GET"]
)
def credential_users():

    users = get_all_users()


    result = []


    for user in users:

        result.append({

            "username":
                user["username"],

            "failed_attempts":
                user["failed_attempts"],

            "locked":
                bool(user["locked"]),

            "created_at":
                user["created_at"]

        })


    return jsonify(result)


@app.route(
    "/api/credential/simulate",
    methods=["POST"]
)
def credential_simulate():

    data = request.get_json(
        silent=True
    ) or {}


    credentials = data.get(
        "credentials",
        []
    )


    if not isinstance(
        credentials,
        list
    ):

        return jsonify({
            "error":
                "Credentials must be a list."
        }), 400


    # Controlled laboratory limit.
    if len(credentials) > 50:

        return jsonify({
            "error":
                "Maximum 50 credential pairs per lab run."
        }), 400


    results = run_credential_simulation(
        credentials,
        get_user
    )


    for result in results:

        log_credential_attempt(

            result["username"],

            result["success"],

            result["reason"]

        )


    successful = sum(

        1
        for result in results
        if result["success"]

    )


    failed = len(results) - successful


    return jsonify({

        "total":
            len(results),

        "successful":
            successful,

        "failed":
            failed,

        "results":
            results

    })


# =====================================================
# CREDENTIAL LOGS
# =====================================================

@app.route(
    "/api/credential/logs",
    methods=["GET"]
)
def credential_logs():

    logs = get_credential_logs()


    result = []


    for log in logs:

        result.append({

            "username":
                log["username"],

            "success":
                bool(log["success"]),

            "reason":
                log["reason"],

            "timestamp":
                log["timestamp"]

        })


    return jsonify(result)


# =====================================================
# CREDENTIAL STATISTICS
# =====================================================

@app.route(
    "/api/credential/statistics",
    methods=["GET"]
)
def credential_statistics():

    return jsonify(
        get_credential_statistics()
    )


# =====================================================
# HEALTH
# =====================================================

@app.route("/health")
def health():

    return jsonify({

        "status":
            "online",

        "application":
            "Password Cracking & Credential Attack Suite"

    })


# =====================================================
# SERVER
# =====================================================

if __name__ == "__main__":

    print("=" * 60)

    print(
        "PASSWORD CRACKING & CREDENTIAL ATTACK SUITE"
    )

    print("=" * 60)

    print(
        "Dashboard:"
        " http://127.0.0.1:5001/"
    )

    print(
        "Password Analyzer:"
        " http://127.0.0.1:5001/password"
    )

    print(
        "Offline Hash Lab:"
        " http://127.0.0.1:5001/hash-lab"
    )

    print(
        "Credential Lab:"
        " http://127.0.0.1:5001/credential-lab"
    )

    print("=" * 60)


    app.run(

        host="127.0.0.1",

        port=5001,

        debug=True

    )