import os
import ipaddress
import httpx

from dotenv import load_dotenv
from datetime import datetime, timezone

from modules import config

load_dotenv()


def classify_threat_level(score: int | None) -> str:
    """
    Classifies an IP threat score.
    """

    if score is None:
        return "unknown"

    if score >= 75:
        return "high"

    if score >= 25:
        return "medium"

    if score > 0:
        return "low"

    return "no_reports"


def interpret_threat_data(data: dict) -> str:
    """
    Creates a human-readable interpretation of threat intelligence data.
    """

    score = data.get("abuseConfidenceScore")
    reports = data.get("totalReports")
    reporters = data.get("numDistinctUsers")

    if score is None:
        return "Threat level cannot be assessed because no confidence score is available."

    if score == 0:
        return "No abuse reports were found during the selected period. This does not prove that the IP address is safe."

    if score >= 75:
        level = "High"
    elif score >= 25:
        level = "Medium"
    else:
        level = "Low"

    return (
        f"TRACE classifies the threat level as {level}. "
        f"The IP address has {reports} abuse reports "
        f"from {reporters} distinct reporters. "
        f"The confidence score is {score}/100. "
        "These findings are based on the threat intelligence provider's data "
        "and do not independently confirm malicious activity."
    )


def process_threat_data(ip_address: str, result: dict) -> dict:
    """
    Processes threat intelligence data returned by a provider.
    """

    return {
        "success": True,
        "ip_address": ip_address,
        "abuse_confidence_score": result.get("abuseConfidenceScore"),
        "threat_level": classify_threat_level(result.get("abuseConfidenceScore")),
        "interpretation": interpret_threat_data(result),
        "total_reports": result.get("totalReports"),
        "distinct_reporters": result.get("numDistinctUsers"),
        "last_reported_at": result.get("lastReportedAt"),
        "country_code": result.get("countryCode"),
        "usage_type": result.get("usageType"),
        "isp": result.get("isp"),
        "domain": result.get("domain"),
        "is_tor": result.get("isTor"),
        "source": "AbuseIPDB",
        "analyzed_at": datetime.now(timezone.utc).isoformat()
    }


def analyze_ip_threat(ip_address: str) -> dict:
    """
    Checks an IP address against AbuseIPDB.
    """

    try:
        address = ipaddress.ip_address(ip_address.strip())

    except ValueError:
        return {
            "success": False,
            "error": "Invalid IP address."
        }

    if not address.is_global:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Threat intelligence lookup requires a global IP address."
        }

    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "AbuseIPDB API key is not configured."
        }

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Accept": "application/json",
        "Key": api_key
    }

    params = {
        "ipAddress": str(address),
        "maxAgeInDays": 90
    }

    try:
        response = httpx.get(
            url,
            headers=headers,
            params=params,
            timeout=config.EXTERNAL_REQUEST_TIMEOUT
        )

        response.raise_for_status()
        result = response.json().get("data", {})

        return {
            "success": True,
            "ip_address": str(address),
            "abuse_confidence_score": result.get("abuseConfidenceScore"),
            "total_reports": result.get("totalReports"),
            "distinct_reporters": result.get("numDistinctUsers"),
            "last_reported_at": result.get("lastReportedAt"),
            "country_code": result.get("countryCode"),
            "usage_type": result.get("usageType"),
            "isp": result.get("isp"),
            "domain": result.get("domain"),
            "is_tor": result.get("isTor"),
            "data_period_days": 90,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "source": "AbuseIPDB"
        }

    except httpx.TimeoutException:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "AbuseIPDB request timed out."
        }

    except httpx.HTTPStatusError as error:
        return {
            "success": False,
            "ip_address": str(address),
            "error": f"AbuseIPDB returned HTTP {error.response.status_code}."
        }

    except httpx.RequestError:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Could not connect to AbuseIPDB."
        }

    except ValueError:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Invalid AbuseIPDB response."
        }