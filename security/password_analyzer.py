import math
import string


def analyze_password(password: str) -> dict:
    score = 0
    recommendations = []

    length = len(password)

    if length >= 8:
        score += 1
    else:
        recommendations.append("Use at least 8 characters.")

    if length >= 12:
        score += 1

    if any(c.islower() for c in password):
        score += 1
    else:
        recommendations.append("Add lowercase letters.")

    if any(c.isupper() for c in password):
        score += 1
    else:
        recommendations.append("Add uppercase letters.")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        recommendations.append("Add numbers.")

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        recommendations.append("Add special characters.")

    charset = 0

    if any(c.islower() for c in password):
        charset += 26

    if any(c.isupper() for c in password):
        charset += 26

    if any(c.isdigit() for c in password):
        charset += 10

    if any(c in string.punctuation for c in password):
        charset += len(string.punctuation)

    if charset:
        entropy = length * math.log2(charset)
    else:
        entropy = 0

    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    else:
        strength = "Strong"

    return {
        "length": length,
        "score": score,
        "strength": strength,
        "estimated_entropy": round(entropy, 2),
        "recommendations": recommendations
    }