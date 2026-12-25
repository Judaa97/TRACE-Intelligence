from datetime import datetime, timezone
from uuid import uuid4
from modules.severity import classify_severity

def calculate_finding_confidence(source: str) -> float | None:
    """
    Returns an initial confidence estimate based on the data source.
    """

    source_confidence = {
        "Python ipaddress": 100.0,
        "RDAP": 90.0,
        "RIPEstat Data API": 90.0,
        "AbuseIPDB": 85.0
    }

    return source_confidence.get(source)

def create_finding(
    entity_type: str,
    entity_value: str,
    finding_type: str,
    title: str,
    description: str,
    source: str,
    evidence_type: str,
    observed_at: str | None = None,
    confidence: float | None = None,
    severity_score: int | float | None = None,
    source_url: str | None = None
) -> dict:
    """
    Creates a standardized TRACE finding.
    """

    allowed_evidence_types = {
        "direct_observation",
        "derived",
        "hypothesis"
    }

    if evidence_type not in allowed_evidence_types:
        raise ValueError("Invalid evidence type.")

    if confidence is not None:
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise ValueError("Confidence must be a number.")

        if not 0 <= confidence <= 100:
            raise ValueError("Confidence must be between 0 and 100.")

    return {
        "finding_id": str(uuid4()),
        "severity_score": severity_score,
        "severity": classify_severity(severity_score),
        "entity_type": entity_type,
        "entity_value": entity_value,
        "finding_type": finding_type,
        "title": title,
        "description": description,
        "source": source,
        "source_url": source_url,
        "observed_at": observed_at,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "evidence_type": evidence_type,
        "confidence": (
            confidence
            if confidence is not None
            else calculate_finding_confidence(source)
        )
    }

def build_ip_findings(analysis: dict) -> list:
    """
    Converts available IP intelligence results into TRACE findings.
    """

    findings = []

    ip_address = analysis.get("ip_address")

    if not ip_address:
        return findings

    # Basic IP information
    basic = analysis.get("basic_analysis") or {}

    if basic.get("success"):
        findings.append(
            create_finding(
                entity_type="ip",
                entity_value=ip_address,
                finding_type="ip_classification",
                title="IP address characteristics identified",
                description=(
                    f"IP version: {basic.get('version')}. "
                    f"Global address: {basic.get('is_global')}. "
                    f"Private address: {basic.get('is_private')}. "
                ),
                source="Python ipaddress",
                evidence_type="direct_observation",
                observed_at=None,
                severity_score=0
            )
        )

    # RDAP network information
    network = analysis.get("network_analysis") or {}

    if network.get("success"):
        network_name = network.get("network_name")

        if network_name:
            findings.append(
                create_finding(
                    entity_type="ip",
                    entity_value=ip_address,
                    finding_type="ip_network",
                    title="IP network information identified",
                    description=(
                        f"RDAP reports the network name as "
                        f"{network_name}."
                    ),
                    source="RDAP",
                    evidence_type="direct_observation",
                    severity_score=0,
                    source_url=f"https://rdap.org/ip/{ip_address}"
                )
            )

    # ASN information
    asn_data = analysis.get("asn_analysis") or {}

    if asn_data.get("success"):
        asn_list = asn_data.get("asns", [])

        for asn in asn_list:
            asn_number = asn.get("asn")
            holder = asn.get("holder")

            if not asn_number or not holder:
                continue

            findings.append(
                create_finding(
                    entity_type="ip",
                    entity_value=ip_address,
                    finding_type="ip_asn",
                    title="Autonomous system identified",
                    description=(
                        f"RIPEstat reports ASN {asn_number} "
                        f"with holder {holder}. "
                        f"Announced: {asn.get('announced')}."
                    ),
                    source=asn_data.get(
                        "source",
                        "RIPEstat Data API"
                    ),
                    evidence_type="direct_observation",
                    severity_score=0,
                    source_url=(
                        "https://stat.ripe.net/"
                        f"{ip_address}"
                    )
                )
            )

    # Threat intelligence
    threat = analysis.get("threat_analysis") or {}

    if threat.get("success"):
        score = threat.get("abuse_confidence_score")

        if score is not None:
            findings.append(
                create_finding(
                    entity_type="ip",
                    entity_value=ip_address,
                    finding_type="ip_threat_intelligence",
                    title="Abuse confidence information available",
                    description=(
                        f"AbuseIPDB reports an abuse confidence score "
                        f"of {score}/100."
                    ),
                    source="AbuseIPDB",
                    evidence_type="direct_observation",
                    severity_score=score,
                    source_url=f"https://www.abuseipdb.com/check/{ip_address}",
                    observed_at=threat.get("last_reported_at")
                )
            )

    return findings

def build_username_findings(analysis: dict) -> list:
    """
    Converts username intelligence results into TRACE findings.

    HTTP responses are recorded as observations.
    A possible profile match is not pfoor of identity.
    """

    findings = []

    if not isinstance(analysis, dict):
        return findings

    username = analysis.get("username")

    if not username:
        return findings

    results = analysis.get("results") or []

    if not isinstance(results, list):
        return findings

    for result in results:
        if not isinstance(result, dict):
            continue

        # Only record actual HTTP responses.
        if not result.get("success"):
            continue

        http_status = result.get("http_status")
        profile_url = result.get("profile_url")
        provider_name = result.get("provider_name")
        status = result.get("status")

        if http_status is None or not profile_url or not provider_name:
            continue

        if status == "possible_match":
            title = "Possible public username profile found"

        elif status == "not_found":
            title = "Username profile not found"

        else:
            title = "Username profile check was inconclusive"

        description = (
            f"{provider_name} returned HTTP status {http_status} "
            f"when cheking username '{username}'. "
            f"Result: {status}. "
            f"This observation does not establish account ownership "
            f"or the identity of the account holder."
        )

        findings.append(
            create_finding(
                entity_type="username",
                entity_value=username,
                finding_type="username_profile_check",
                title=title,
                description=description,
                source=provider_name,
                source_url=profile_url,
                evidence_type="direct_observation",
                observed_at=result.get("checked_at"),
                confidence=100.0,
                severity_score=0
            )
        )

    return findings

def build_email_findings(analysis: dict) -> list:
    """
    Converts email DNS analysis results into TRACE findings.

    Records successful DNS observations only.
    Missing records are observations, not proof that
    an email address or mail service does not exist.
    """

    findings = []

    if not isinstance(analysis, dict):
        return findings

    if not analysis.get("success"):
        return findings

    email = analysis.get("email")
    email_analysis = analysis.get("analysis")

    if not email or not isinstance(email_analysis, dict):
        return findings

    if not email_analysis.get("success"):
        return findings

    observed_at = email_analysis.get("analyzed_at")
    source = email_analysis.get("source", "DNS resolver")

    record_types = [
        {
            "key": "mx",
            "finding_type": "email_mx",
            "configured_title": "Email MX records found",
            "missing_title": "No email MX records found",
            "description_name": "MX"
        },
        {
            "key": "spf",
            "finding_type": "email_spf",
            "configured_title": "SPF record found",
            "missing_title": "No SPF record found",
            "description_name": "SPF"
        },
        {
            "key": "dmarc",
            "finding_type": "email_dmarc",
            "configured_title": "DMARC record found",
            "missing_title": "No DMARC record found",
            "description_name": "DMARC"
        }
    ]

    for record_type in record_types:
        key = record_type["key"]
        result = email_analysis.get(key)

        if not isinstance(result, dict):
            continue

        if not result.get("success"):
            continue

        records = result.get("records", [])

        if not isinstance(records, list):
            continue

        configured = result.get("configured")

        if configured is None:
            configured = bool(records)

        if configured:
            title = record_type["configured_title"]
            record_description = ", ".join(records)
        else:
            title = record_type["missing_title"]
            record_description = "No matching DNS record was returned."

        description = (
            f"{record_type['description_name']} DNS analysis "
            f"for email domain '{email.rsplit('@', 1)[1]}'. "
            f"{record_description} "
            f"This is a technical DNS observation and does not "
            f"verify the existence or ownership of the email address."
        )

        findings.append(
            create_finding(
                entity_type="email",
                entity_value=email,
                finding_type=record_type["finding_type"],
                title=title,
                description=description,
                source=source,
                evidence_type="direct_observation",
                observed_at=observed_at,
                severity_score=0
            )
        )

    return findings