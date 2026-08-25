from collections import Counter
from datetime import datetime, timedelta


# Detection thresholds
FAILED_ATTEMPT_THRESHOLD = 5
SUSPICIOUS_ATTEMPT_THRESHOLD = 3

RAPID_ATTEMPT_WINDOW_SECONDS = 60
RAPID_ATTEMPT_THRESHOLD = 5

CREDENTIAL_STUFFING_USERNAME_THRESHOLD = 3


def _parse_timestamp(timestamp):
    """
    Convert a timestamp into a datetime object.

    Supports SQLite-style timestamps such as:
    2026-08-20 12:30:00
    """

    if isinstance(timestamp, datetime):
        return timestamp

    if not timestamp:
        return None

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f"
    ]

    for fmt in formats:

        try:

            return datetime.strptime(
                str(timestamp),
                fmt
            )

        except ValueError:
            continue

    return None


def detect_brute_force(events):
    """
    Detect repeated failed attempts against
    the same username.

    This function only analyzes supplied
    laboratory events.
    """

    failures = Counter()

    for event in events:

        username = event.get(
            "username"
        )

        success = event.get(
            "success"
        )

        if (
            username
            and not success
        ):

            failures[username] += 1


    detections = []

    for username, count in failures.items():

        if count >= FAILED_ATTEMPT_THRESHOLD:

            detections.append({

                "attack_type":
                    "Brute Force",

                "username":
                    username,

                "severity":
                    "Critical",

                "confidence":
                    "High",

                "attempts":
                    count,

                "description":
                    (
                        f"{count} failed authentication "
                        f"attempts detected for account "
                        f"'{username}'."
                    )

            })

        elif count >= SUSPICIOUS_ATTEMPT_THRESHOLD:

            detections.append({

                "attack_type":
                    "Possible Brute Force",

                "username":
                    username,

                "severity":
                    "High",

                "confidence":
                    "Medium",

                "attempts":
                    count,

                "description":
                    (
                        f"{count} failed authentication "
                        f"attempts detected for account "
                        f"'{username}'."
                    )

            })


    return detections


def detect_credential_stuffing(events):
    """
    Detect multiple usernames being targeted
    by failed authentication attempts.

    This is a defensive pattern detector for
    the local laboratory.
    """

    failed_users = set()

    for event in events:

        username = event.get(
            "username"
        )

        success = event.get(
            "success"
        )

        if (
            username
            and not success
        ):

            failed_users.add(
                username
            )


    if (
        len(failed_users)
        >= CREDENTIAL_STUFFING_USERNAME_THRESHOLD
    ):

        return [{

            "attack_type":
                "Credential Stuffing",

            "username":
                ", ".join(
                    sorted(failed_users)
                ),

            "severity":
                "High",

            "confidence":
                "Medium",

            "attempts":
                len(failed_users),

            "description":
                (
                    f"Failed authentication attempts "
                    f"were observed against "
                    f"{len(failed_users)} different "
                    f"laboratory accounts."
                )

        }]


    return []


def detect_unknown_users(events):
    """
    Detect repeated authentication attempts
    against usernames that do not exist in
    the laboratory user database.
    """

    unknown_users = Counter()

    for event in events:

        event_type = event.get(
            "event_type",
            ""
        )

        username = event.get(
            "username"
        )

        if (
            username
            and event_type == "UNKNOWN_USER"
        ):

            unknown_users[
                username
            ] += 1


    detections = []


    for username, count in unknown_users.items():

        if count >= SUSPICIOUS_ATTEMPT_THRESHOLD:

            detections.append({

                "attack_type":
                    "Account Enumeration",

                "username":
                    username,

                "severity":
                    "Medium",

                "confidence":
                    "Medium",

                "attempts":
                    count,

                "description":
                    (
                        f"Repeated authentication "
                        f"attempts were made against "
                        f"unknown account '{username}'."
                    )

            })


    return detections


def detect_rapid_attempts(events):
    """
    Detect many failed authentication attempts
    within a short laboratory time window.
    """

    parsed_events = []


    for event in events:

        if event.get("success"):

            continue

        timestamp = _parse_timestamp(
            event.get("timestamp")
        )

        if timestamp is not None:

            parsed_events.append(
                (
                    timestamp,
                    event
                )
            )


    parsed_events.sort(
        key=lambda item: item[0]
    )


    detections = []


    for index in range(
        len(parsed_events)
    ):

        start_time = (
            parsed_events[index][0]
        )

        end_time = (
            start_time
            + timedelta(
                seconds=RAPID_ATTEMPT_WINDOW_SECONDS
            )
        )


        count = 0


        for timestamp, _ in parsed_events[index:]:

            if timestamp <= end_time:

                count += 1

            else:

                break


        if count >= RAPID_ATTEMPT_THRESHOLD:

            detections.append({

                "attack_type":
                    "Rapid Authentication Attack",

                "username":
                    "Multiple Accounts",

                "severity":
                    "High",

                "confidence":
                    "High",

                "attempts":
                    count,

                "description":
                    (
                        f"{count} failed authentication "
                        f"events occurred within "
                        f"{RAPID_ATTEMPT_WINDOW_SECONDS} "
                        f"seconds."
                    )

            })

            break


    return detections


def analyze_events(events):
    """
    Run all attack-detection rules against
    laboratory authentication events.
    """

    if not isinstance(
        events,
        list
    ):

        raise ValueError(
            "events must be a list"
        )


    detections = []


    detections.extend(
        detect_brute_force(
            events
        )
    )


    detections.extend(
        detect_credential_stuffing(
            events
        )
    )


    detections.extend(
        detect_unknown_users(
            events
        )
    )


    detections.extend(
        detect_rapid_attempts(
            events
        )
    )


    # Remove duplicate detections
    unique = []


    seen = set()


    for detection in detections:

        key = (
            detection["attack_type"],
            detection["username"]
        )


        if key not in seen:

            seen.add(key)

            unique.append(
                detection
            )


    return unique


def calculate_risk_score(detections):
    """
    Calculate a simple laboratory risk score.

    This score is for visualization and education;
    it is not a production security score.
    """

    score = 0


    for detection in detections:

        severity = (
            detection
            .get("severity", "")
            .lower()
        )


        if severity == "critical":

            score += 40

        elif severity == "high":

            score += 25

        elif severity == "medium":

            score += 15

        else:

            score += 5


    return min(
        score,
        100
    )


def get_risk_level(score):

    if score >= 75:

        return "Critical"

    if score >= 50:

        return "High"

    if score >= 25:

        return "Medium"

    return "Low"


def run_attack_detection(events):

    detections = analyze_events(
        events
    )


    risk_score = calculate_risk_score(
        detections
    )


    return {

        "detections":
            detections,

        "detection_count":
            len(detections),

        "risk_score":
            risk_score,

        "risk_level":
            get_risk_level(
                risk_score
            )

    }