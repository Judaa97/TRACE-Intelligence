
from modules.findings import build_email_findings


def make_email_analysis():
    return {
        "success": True,
        "email": "user@example.com",
        "analysis": {
            "success": True,
            "domain": "example.com",
            "source": "DNS resolver",
            "analyzed_at": "2026-12-25T10:00:00+00:00",
            "mx": {
                "success": True,
                "records": ["10 mail.example.com"],
                "configured": True
            },
            "spf": {
                "success": True,
                "records": ["v=spf1 -all"],
                "configured": True
            },
            "dmarc": {
                "success": True,
                "records": ["v=DMARC1; p=reject"],
                "configured": True
            }
        }
    }


def test_build_email_findings_creates_three_findings():
    result = build_email_findings(make_email_analysis())

    assert len(result) == 3

    finding_types = {
        finding["finding_type"]
        for finding in result
    }

    assert finding_types == {
        "email_mx",
        "email_spf",
        "email_dmarc"
    }


def test_build_email_findings_preserves_email_address():
    result = build_email_findings(make_email_analysis())

    for finding in result:
        assert finding["entity_type"] == "email"
        assert finding["entity_value"] == "user@example.com"


def test_build_email_findings_records_missing_records():
    analysis = make_email_analysis()

    analysis["analysis"]["spf"] = {
        "success": True,
        "records": [],
        "configured": False
    }

    result = build_email_findings(analysis)

    spf_finding = next(
        finding for finding in result
        if finding["finding_type"] == "email_spf"
    )

    assert "No SPF record found" in spf_finding["title"]
    assert spf_finding["evidence_type"] == "direct_observation"


def test_build_email_findings_skips_failed_dns_queries():
    analysis = make_email_analysis()

    analysis["analysis"]["dmarc"] = {
        "success": False,
        "records": [],
        "configured": False,
        "status": "timeout"
    }

    result = build_email_findings(analysis)

    assert len(result) == 2

    finding_types = {
        finding["finding_type"]
        for finding in result
    }

    assert "email_dmarc" not in finding_types


def test_build_email_findings_rejects_unsuccessful_analysis():
    analysis = make_email_analysis()
    analysis["success"] = False

    result = build_email_findings(analysis)

    assert result == []


def test_build_email_findings_handles_invalid_input():
    assert build_email_findings(None) == []
    assert build_email_findings({}) == []
    assert build_email_findings("invalid") == []
