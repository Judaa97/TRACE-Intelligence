
"""
Email Intelligence module for TRACE Intelligence.

Performs technical DNS analysis of an email domain.
Checks MX, SPF and DMARC records.

DNS records are treated as technical observations.
Their presence does not prove that an email address exists.
"""

from datetime import datetime, timezone

import dns.exception
import dns.resolver

from modules import config
from modules.input_classifier import classify_input


def query_dns_record(
    record_name: str,
    record_type: str
) -> dict:
    """
    Queries a DNS record and returns a normalized result.
    """

    try:
        answers = dns.resolver.resolve(
            record_name,
            record_type,
            lifetime=config.EXTERNAL_REQUEST_TIMEOUT
        )

        records = sorted({
            answer.to_text().strip('"')
            for answer in answers
        })

        return {
            "success": True,
            "records": records,
            "record_count": len(records)
        }

    except dns.resolver.NXDOMAIN:
        return {
            "success": True,
            "records": [],
            "record_count": 0,
            "status": "not_found"
        }

    except dns.resolver.NoAnswer:
        return {
            "success": True,
            "records": [],
            "record_count": 0,
            "status": "not_found"
        }

    except dns.resolver.NoNameservers:
        return {
            "success": False,
            "records": [],
            "record_count": 0,
            "status": "dns_error",
            "error": "No DNS nameservers could answer the query."
        }

    except dns.exception.Timeout:
        return {
            "success": False,
            "records": [],
            "record_count": 0,
            "status": "timeout",
            "error": "DNS query timed out."
        }

    except dns.exception.DNSException as error:
        return {
            "success": False,
            "records": [],
            "record_count": 0,
            "status": "dns_error",
            "error": str(error)
        }


def analyze_email_domain(domain: str) -> dict:
    """
    Analyzes email-related DNS records for a domain.
    """

    classification = classify_input(domain)

    if (
        not classification["valid"]
        or classification["type"] != "domain"
    ):
        return {
            "success": False,
            "error": "Invalid email domain."
        }

    normalized_domain = classification["value"]

    analyzed_at = datetime.now(timezone.utc).isoformat()

    # MX records
    mx_result = query_dns_record(
        normalized_domain,
        "MX"
    )

    # SPF is published as a TXT record.
    txt_result = query_dns_record(
        normalized_domain,
        "TXT"
    )

    spf_records = [
        record
        for record in txt_result["records"]
        if record.lower().startswith("v=spf1")
    ]

    # DMARC is published under _dmarc subdomain.
    dmarc_result = query_dns_record(
        f"_dmarc.{normalized_domain}",
        "TXT"
    )

    dmarc_records = [
        record
        for record in dmarc_result["records"]
        if record.lower().startswith("v=dmarc1")
    ]

    return {
        "success": True,
        "domain": normalized_domain,
        "analyzed_at": analyzed_at,
        "source": "DNS resolver",
        "mx": {
            **mx_result,
            "configured": bool(mx_result["records"])
        },
        "spf": {
            "success": txt_result["success"],
            "records": spf_records,
            "configured": bool(spf_records),
            "record_count": len(spf_records)
        },
        "dmarc": {
            **dmarc_result,
            "records": dmarc_records,
            "configured": bool(dmarc_records)
        }
    }


def analyze_email_address(email: str) -> dict:
    """
    Analyzes the domain associated with an email address.

    Does not attempt to verify mailbox existence.
    """

    classification = classify_input(email)

    if (
        not classification["valid"]
        or classification["type"] != "email"
    ):
        return {
            "success": False,
            "error": "Invalid email address."
        }

    normalized_email = classification["value"]

    domain = normalized_email.rsplit("@", 1)[1]

    analysis = analyze_email_domain(domain)

    return {
        "success": analysis["success"],
        "email": normalized_email,
        "domain": domain,
        "analysis": analysis,
        "analyzed_at": datetime.now(timezone.utc).isoformat()
    }
