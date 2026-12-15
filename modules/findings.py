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