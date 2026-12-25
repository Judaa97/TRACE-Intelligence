
import ipaddress
import re


def classify_input(value: str) -> dict:
    """
    Classifies search input as:
    username, email, ip, domain or unknown.
    """

    if not isinstance(value, str):
        return {
            "type": "unknown",
            "valid": False,
            "message": "Search input must be a string."
        }

    value = value.strip()

    if not value:
        return {
            "type": "unknown",
            "valid": False,
            "message": "Search input cannot be empty."
        }

    # IP address identification
    try:
        ipaddress.ip_address(value)

        return {
            "type": "ip",
            "valid": True,
            "value": value
        }

    except ValueError:
        pass

    # Email address identification
    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if re.fullmatch(email_pattern, value):
        local_part, domain_part = value.rsplit("@", 1)

        normalized_email = (
            f"{local_part}@{domain_part.lower()}"
        )

        return {
            "type": "email",
            "valid": True,
            "value": normalized_email
        }

    # Domain identification
    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    if re.fullmatch(domain_pattern, value):
        return {
            "type": "domain",
            "valid": True,
            "value": value.lower()
        }

    # Username identification
    username_pattern = r"^[a-zA-Z0-9_.-]{2,50}$"

    if re.fullmatch(username_pattern, value):
        return {
            "type": "username",
            "valid": True,
            "value": value
        }

    return {
        "type": "unknown",
        "valid": False,
        "message": "Unsupported search input."
    }
