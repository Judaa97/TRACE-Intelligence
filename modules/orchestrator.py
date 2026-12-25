
from modules import config
from modules.input_classifier import classify_input
from modules.investigation import (
    create_investigation,
    add_entity,
    add_finding,
    add_relationship,
    generate_investigation_summary
)
from modules.ip_risk_overview import analyze_ip_risk_overview
from modules.domain_intelligence import analyze_domain
from modules.username_intelligence import analyze_username
from modules.findings import (
    create_finding,
    build_username_findings,
    build_email_findings
)

from modules.email_intelligence import analyze_email_address

def start_investigation(
        value: str,
        title: str | None = None,
        description: str | None = None
) -> dict:
    """
    Starts an investigation based on the detected input type.
    Supports IP addresses, domains and usernames.
    """

    classification = classify_input(value)

    if not classification.get("valid"):
        return {
            "success": False,
            "error": classification.get(
                "message",
                "Invalid search input."
            ),
            "classification": classification
        }

    entity_type = classification["type"]
    entity_value = classification["value"]

    investigation_title = title or f"{entity_type.title()} Investigation"

    investigation = create_investigation(
        title=investigation_title,
        description=description
    )

    entity = add_entity(
        investigation,
        entity_type=entity_type,
        entity_value=entity_value
    )

    entities = [entity]
    ip_analyses = []
    ip_analysis_errors = []

    if entity_type == "ip":
        analysis = analyze_ip_risk_overview(entity_value)

        if not analysis.get("success"):
            return {
                "success": False,
                "investigation": investigation,
                "entity": entity,
                "entities": entities,
                "analysis": analysis,
                "classification": classification
            }

        findings = analysis.get("findings", [])

    elif entity_type == "domain":
        analysis = analyze_domain(entity_value)

        if not analysis.get("success"):
            return {
                "success": False,
                "investigation": investigation,
                "entity": entity,
                "entities": entities,
                "analysis": analysis,
                "classification": classification
            }

        domain_finding = create_finding(
            entity_type="domain",
            entity_value=entity_value,
            finding_type="domain_dns_resolution",
            title="Domain DNS resolution completed",
            description=(
                f"Domain resolved to "
                f"{analysis['ip_count']} IP address(es). "
                f"Resolved addresses: "
                f"{', '.join(analysis['ip_addresses']) or 'None'}."
            ),
            source=analysis["source"],
            evidence_type="direct_observation",
            observed_at=analysis["analyzed_at"]
        )

        findings = [domain_finding]

        unique_ip_addresses = list(dict.fromkeys(analysis["ip_addresses"]))

        ip_analysis_limit = config.MAX_IP_ANALYSES_PER_DOMAIN

        ip_addresses_to_analyze = unique_ip_addresses[:ip_analysis_limit]

        ip_addresses_skipped = max(
            0,
            len(unique_ip_addresses) - ip_analysis_limit
        )

        for ip_address in ip_addresses_to_analyze:
            ip_entity = add_entity(
                investigation,
                entity_type="ip",
                entity_value=ip_address
            )

            entities.append(ip_entity)

            add_relationship(
                investigation,
                source_entity_id=entity["entity_id"],
                target_entity_id=ip_entity["entity_id"],
                relationship_type="resolves_to",
                description=(
                    f"DNS lookup resolved {entity_value} "
                    f"to {ip_address}."
                ),
                evidence_type="direct_observation",
                source=analysis["source"]
            )

            try:
                ip_analysis = analyze_ip_risk_overview(ip_address)

            except Exception as error:
                ip_analysis_errors.append({
                    "ip_address": ip_address,
                    "error": str(error),
                    "error_type": type(error).__name__
                })
                continue

            ip_analyses.append({
                "ip_address": ip_address,
                "analysis": ip_analysis
            })

            if not ip_analysis.get("success"):
                ip_analysis_errors.append({
                    "ip_address": ip_address,
                    "error": ip_analysis.get(
                        "error",
                        "IP analysis failed."
                    )
                })
                continue

            findings.extend(ip_analysis.get("findings", []))

    elif entity_type == "email":
        analysis = analyze_email_address(entity_value)

        if not analysis.get("success"):
            return {
                "success": False,
                "investigation": investigation,
                "entity": entity,
                "entities": entities,
                "analysis": analysis,
                "classification": classification
            }

        findings = build_email_findings(analysis)

    elif entity_type == "username":
        analysis = analyze_username(entity_value)

        if not analysis.get("success"):
            return {
                "success": False,
                "investigation": investigation,
                "entity": entity,
                "entities": entities,
                "analysis": analysis,
                "classification": classification
            }

        findings = build_username_findings(analysis)

    else:
        return {
            "success": False,
            "error": (
                f"Analysis module for {entity_type} "
                "is not implemented yet."
            ),
            "investigation": investigation,
            "entity": entity,
            "entities": entities,
            "classification": classification
        }

    for finding in findings:
        add_finding(
            investigation,
            finding
        )

    return {
        "success": True,
        "investigation": investigation,
        "entity": entity,
        "entities": entities,
        "classification": classification,
        "analysis": analysis,
        "ip_analyses": ip_analyses,
        "ip_analysis_errors": ip_analysis_errors,
        "ip_analysis_limit": (
            ip_analysis_limit
            if classification["type"] == "domain"
            else None
        ),
        "ip_addresses_skipped": (
            ip_addresses_skipped
            if classification["type"] == "domain"
            else 0
        ),
        "summary": generate_investigation_summary(investigation)
    }


def start_ip_investigation(
        ip_address: str,
        title: str = "IP Investigation",
        description: str | None = None
) -> dict:
    """
    Backward-compatible IP investigation function.
    """

    return start_investigation(
        value=ip_address,
        title=title,
        description=description
    )
