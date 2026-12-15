
import ipaddress
import re


def classify_input(value: str) -> dict:
    """
    Tunnistaa hakusyötteen tyypin:
    username, email, ip, domain tai unknown.
    """

    value = value.strip()

    if not value:
        return {
            "type": "unknown",
            "valid": False,
            "message": "Search input cannot be empty."
        }

    # IP-osoitteen tunnistus
    try:
        ipaddress.ip_address(value)
        return {
            "type": "ip",
            "valid": True,
            "value": value
        }
    except ValueError:
        pass

    # Sähköpostiosoitteen tunnistus
    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if re.match(email_pattern, value):
        return {
            "type": "email",
            "valid": True,
            "value": value
        }

    # Verkkotunnuksen tunnistus
    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    if re.match(domain_pattern, value):
        return {
            "type": "domain",
            "valid": True,
            "value": value.lower()
        }

    # Käyttäjätunnuksen tunnistus
    username_pattern = r"^[a-zA-Z0-9_.-]{2,50}$"

    if re.match(username_pattern, value):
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
