from datetime import datetime, timezone

from modules.ip_intelligence import analyze_ip_full
from modules.risk_scoring import generate_risk_assessment
from modules.findings import build_ip_findings

def calculate_coverage(analysis: dict) -> dict:
    """
    Calculates how many intelligence modules returned usable results.
    """

    modules = {
        "basic_analysis": analysis.get("basic_analysis"),
        "network_analysis": analysis.get("network_analysis"),
        "asn_analysis": analysis.get("asn_analysis"),
        "threat_analysis": analysis.get("threat_analysis")
    }

    available = [
        name for name, result in modules.items()
        if isinstance(result, dict) and result.get("success") is True
    ]

    return {
        "available_sources": len(available),
        "total_sources": len(modules),
        "coverage": f"{len(available)}/{len(modules)}",
        "available_modules": available,
        "unavailable_modules": [
            name for name in modules if name not in available
        ]
    }

def generate_warnings(analysis: dict) -> list:
    """
    Generates warnings based on unavailable intelligence modules.
    """

    warnings = []

    modules = {
        "IP Intelligence": analysis.get("basic_analysis"),
        "Network Intelligence": analysis.get("network_analysis"),
        "ASN Intelligence": analysis.get("asn_analysis"),
        "Threat Intelligence": analysis.get("threat_analysis")
    }

    for module_name, result in modules.items():

        if not isinstance(result, dict):
            warnings.append(
                f"{module_name}: No analysis result available."
            )

        elif not result.get("success"):
            error = result.get("error", "Unknown error.")

            warnings.append(
                f"{module_name}: {error}"
            )

    return warnings

def parse_report_date(value: str | None) -> datetime | None:
    """
    Converts an ISO 8601 timestamp into a timezone-aware datetime.
    """

    if value is None:
        return None

    if not isinstance(value, str):
        return None

    try:
        report_date = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if report_date.tzinfo is None:
            return None

        return report_date

    except ValueError:
        return None

def generate_overall_assessment(analysis: dict) -> str:
    """
    Generates a preliminary overall assessment from available IP intelligence.
    """

    basic = analysis.get("basic_analysis", {})
    threat = analysis.get("threat_analysis", {})

    if not basic.get("success"):
        return "IP analysis could not be completed."

    if not threat.get("success"):
        return (
            "Technical IP information is available, but threat intelligence "
            "data is incomplete. A reliable overall threat assessment "
            "cannot be made."
        )

    threat_level = threat.get("threat_level")

    if threat_level == "high":
        return (
            "The IP address has a high abuse confidence score. "
            "Further investigation is recommended. This does not independently "
            "confirm malicious activity."
        )

    if threat_level == "medium":
        return (
            "The IP address has a moderate abuse confidence score. "
            "Review the available reports and context before drawing conclusions."
        )

    if threat_level == "low":
        return (
            "The IP address has a low abuse confidence score. "
            "This does not guarantee that the address is safe."
        )

    if threat_level == "no_reports":
        return (
            "No abuse reports were found during the selected period. "
            "This does not prove that the IP address is safe."
        )

    return "Threat level is unknown based on the available information."

def analyze_ip_risk_overview(ip_address: str) -> dict:
    """
    Generates a complete IP risk overview.
    """

    analysis = analyze_ip_full(ip_address)

    if not analysis.get("success"):
        return {
            "success": False,
            "ip_address": ip_address,
            "error": analysis.get("error", "IP analysis failed."),
            "analyzed_at": datetime.now(timezone.utc).isoformat()
        }

    coverage = calculate_coverage(analysis)
    warnings = generate_warnings(analysis)
    assessment = generate_overall_assessment(analysis)
    findings = build_ip_findings(analysis)

    threat = analysis["threat_analysis"]

    risk_assessment = generate_risk_assessment(
        abuse_confidence_score=threat.get("abuse_confidence_score"),
        total_reports=threat.get("total_reports"),
        distinct_reporters=threat.get("distinct_reporters"),
        last_reported_at=parse_report_date(
            threat.get("last_reported_at")
        )
    )

    return {
        "success": True,
        "ip_address": analysis["ip_address"],
        "coverage": coverage,
        "risk_assessment": risk_assessment,
        "findings": findings,
        "basic_analysis": analysis["basic_analysis"],
        "network_analysis": analysis["network_analysis"],
        "asn_analysis": analysis["asn_analysis"],
        "threat_analysis": analysis["threat_analysis"],
        "warnings": warnings,
        "overall_assessment": assessment,
        "analyzed_at": datetime.now(timezone.utc).isoformat()
    }