
"""
Username Intelligence module for TRACE Intelligence.

Checks publicly accessible profile URLs on supported platforms.
HTTP responses are treated as indicators, not proof of identity.
"""

from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from modules import config
from modules.input_classifier import classify_input


# Only predefined public platforms are supported.
# User input is never allowed to determine the destination host.
USERNAME_PROVIDERS = {
    "github": {
        "name": "GitHub",
        "url": "https://github.com/{username}",
    },
    "gitlab": {
        "name": "GitLab",
        "url": "https://gitlab.com/{username}",
    },
}


def check_username_on_provider(
    username: str,
    provider_id: str
) -> dict:
    """
    Checks whether a public profile may exist on a supported platform.

    A successful HTTP response is not proof of account ownership.
    """

    classification = classify_input(username)

    if not classification["valid"] or classification["type"] != "username":
        return {
            "success": False,
            "error": "Invalid username."
        }

    if provider_id not in USERNAME_PROVIDERS:
        return {
            "success": False,
            "error": "Unsupported username provider."
        }

    provider = USERNAME_PROVIDERS[provider_id]

    safe_username = quote(classification["value"], safe="")

    profile_url = provider["url"].format(
        username=safe_username
    )

    checked_at = datetime.now(timezone.utc).isoformat()

    try:
        response = httpx.get(
            profile_url,
            timeout=config.EXTERNAL_REQUEST_TIMEOUT,
            follow_redirects=True,
            headers={
                "User-Agent": "TRACE-Intelligence/1.0"
            }
        )

        if response.status_code == 200:
            status = "possible_match"
            description = (
                "The profile URL returned HTTP 200. "
                "The existence of an account has not been independently verified."
            )

        elif response.status_code == 404:
            status = "not_found"
            description = (
                "The profile URL returned HTTP 404. "
                "No public profile was found at the checked URL."
            )

        elif response.status_code in (403, 429):
            status = "inconclusive"
            description = (
                "The platform restricted or rate-limited the request."
            )

        else:
            status = "inconclusive"
            description = (
                f"The platform returned HTTP {response.status_code}."
            )

        return {
            "success": True,
            "username": classification["value"],
            "provider": provider_id,
            "provider_name": provider["name"],
            "profile_url": profile_url,
            "http_status": response.status_code,
            "status": status,
            "description": description,
            "evidence_type": "direct_observation",
            "checked_at": checked_at
        }

    except httpx.TimeoutException:
        return {
            "success": False,
            "username": classification["value"],
            "provider": provider_id,
            "status": "inconclusive",
            "error": "Request timed out.",
            "error_type": "TimeoutException",
            "checked_at": checked_at
        }

    except httpx.RequestError as error:
        return {
            "success": False,
            "username": classification["value"],
            "provider": provider_id,
            "status": "inconclusive",
            "error": str(error),
            "error_type": type(error).__name__,
            "checked_at": checked_at
        }


def analyze_username(username: str) -> dict:
    """
    Checks a username against all configured providers.
    """

    classification = classify_input(username)

    if not classification["valid"] or classification["type"] != "username":
        return {
            "success": False,
            "username": username,
            "error": "Invalid username."
        }

    normalized_username = classification["value"]

    results = []

    for provider_id in USERNAME_PROVIDERS:
        result = check_username_on_provider(
            normalized_username,
            provider_id
        )

        results.append(result)

    possible_matches = sum(
        1 for result in results
        if result.get("status") == "possible_match"
    )

    return {
        "success": True,
        "username": normalized_username,
        "providers_checked": len(results),
        "possible_matches": possible_matches,
        "results": results,
        "analyzed_at": datetime.now(timezone.utc).isoformat()
    }
