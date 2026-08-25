from collections import defaultdict
from datetime import datetime


class AttackDetector:

    def __init__(self):
        self.failed_attempts = defaultdict(int)
        self.events = []

    def record_login_failure(self, username, ip="127.0.0.1"):

        key = f"{username}:{ip}"

        self.failed_attempts[key] += 1

        event = {
            "username": username,
            "ip": ip,
            "attempts": self.failed_attempts[key],
            "timestamp": datetime.now().isoformat()
        }

        self.events.append(event)

        return self.failed_attempts[key]

    def is_suspicious(self, username, ip="127.0.0.1"):

        key = f"{username}:{ip}"

        return self.failed_attempts[key] >= 5

    def get_events(self):
        return self.events