"""
Central configuration for TRACE Intelligence.
"""

import os

from dotenv import load_dotenv


# Load environment variables from the project's .env file.
load_dotenv()


def get_int_setting(name: str, default: int) -> int:
    """
    Reads an integer configuration value from environment variables.
    Uses the default value if the variable is not configured.
    """

    value = os.getenv(name)

    if value is None:
        return default

    try:
        parsed_value = int(value)

    except ValueError:
        raise ValueError(
            f"Configuration value {name} must be an integer."
        )

    if parsed_value <= 0:
        raise ValueError(
            f"Configuration value {name} must be greater than zero."
        )

    return parsed_value


# Maximum number of unique IP addresses automatically analyzed
# during a single domain investigation.
MAX_IP_ANALYSES_PER_DOMAIN = get_int_setting(
    "TRACE_MAX_IP_ANALYSES_PER_DOMAIN",
    20
)


# Maximum time in seconds to wait for external intelligence sources.
EXTERNAL_REQUEST_TIMEOUT = get_int_setting(
    "TRACE_EXTERNAL_REQUEST_TIMEOUT",
    10
)


# Maximum time in seconds to wait for RDAP requests.
RDAP_REQUEST_TIMEOUT = get_int_setting(
    "TRACE_RDAP_REQUEST_TIMEOUT",
    15
)