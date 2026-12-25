
from modules import orchestrator


def make_test_finding(finding_id="finding-test-001", **overrides):
    finding = {
        "finding_id": finding_id,
        "entity_type": "ip",
        "entity_value": "8.8.8.8",
        "finding_type": "ip_classification",
        "title": "IP address characteristics identified",
        "description": "Test finding description.",
        "source": "Test source",
        "evidence_type": "direct_observation",
        "severity": "informational",
        "severity_score": 0,
    }

    finding.update(overrides)
    return finding


def make_domain_analysis(ip_addresses):
    return {
        "success": True,
        "domain": "example.com",
        "ip_addresses": ip_addresses,
        "ip_count": len(ip_addresses),
        "analyzed_at": "2026-12-15T12:00:00+00:00",
        "source": "Test DNS resolver",
    }


def make_ip_analysis(ip_address, finding_id="ip-finding-001"):
    return {
        "success": True,
        "ip_address": ip_address,
        "findings": [
            make_test_finding(
                finding_id=finding_id,
                entity_value=ip_address
            )
        ]
    }


def test_start_ip_investigation_creates_investigation(monkeypatch):
    fake_analysis = {
        "success": True,
        "ip_address": "8.8.8.8",
        "findings": [make_test_finding()],
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip_address: fake_analysis
    )

    result = orchestrator.start_ip_investigation("8.8.8.8")

    assert result["success"] is True
    assert result["entity"]["entity_type"] == "ip"
    assert result["entity"]["entity_value"] == "8.8.8.8"
    assert len(result["investigation"]["entities"]) == 1
    assert len(result["investigation"]["findings"]) == 1
    assert result["summary"]["entity_count"] == 1
    assert result["summary"]["finding_count"] == 1


def test_start_ip_investigation_handles_analysis_failure(monkeypatch):
    fake_analysis = {
        "success": False,
        "error": "IP analysis failed."
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip_address: fake_analysis
    )

    result = orchestrator.start_ip_investigation("8.8.8.8")

    assert result["success"] is False
    assert result["analysis"]["error"] == "IP analysis failed."
    assert len(result["investigation"]["entities"]) == 1
    assert len(result["investigation"]["findings"]) == 0


def test_start_ip_investigation_adds_multiple_findings(monkeypatch):
    fake_analysis = {
        "success": True,
        "ip_address": "8.8.8.8",
        "findings": [
            make_test_finding("finding-001"),
            make_test_finding("finding-002"),
            make_test_finding("finding-003"),
        ],
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip_address: fake_analysis
    )

    result = orchestrator.start_ip_investigation("8.8.8.8")

    assert result["success"] is True
    assert len(result["investigation"]["findings"]) == 3
    assert result["summary"]["finding_count"] == 3


def test_start_investigation_rejects_invalid_input():
    result = orchestrator.start_investigation("")

    assert result["success"] is False
    assert "error" in result


def test_start_investigation_rejects_unsupported_input():
    result = orchestrator.start_investigation("invalid input !")

    assert result["success"] is False
    assert result["classification"]["valid"] is False


def test_start_investigation_handles_domain(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis(["93.184.216.34"])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: {
            "success": True,
            "ip_address": ip,
            "findings": []
        }
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert result["entity"]["entity_type"] == "domain"
    assert result["entity"]["entity_value"] == "example.com"
    assert len(result["investigation"]["findings"]) == 1
    assert result["summary"]["finding_count"] == 1


def test_start_investigation_handles_domain_failure(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: {
            "success": False,
            "error": "DNS resolution failed.",
        }
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is False
    assert result["analysis"]["error"] == "DNS resolution failed."
    assert len(result["investigation"]["findings"]) == 0


def test_start_investigation_reports_email_analysis_failure(monkeypatch):
    fake_analysis = {
        "success": False,
        "email": "test@example.com",
        "error": "Email analysis failed."
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_email_address",
        lambda email: fake_analysis
    )

    result = orchestrator.start_investigation("test@example.com")

    assert result["success"] is False
    assert result["entity"]["entity_type"] == "email"
    assert result["analysis"]["success"] is False
    assert result["analysis"]["error"] == "Email analysis failed."

def test_start_investigation_handles_username(monkeypatch):
    fake_analysis = {
        "success": True,
        "username": "test_username",
        "providers_checked": 2,
        "possible_matches": 1,
        "results": [
            {
                "success": True,
                "provider": "github",
                "provider_name": "GitHub",
                "profile_url": "https://github.com/test_username",
                "http_status": 200,
                "status": "possible_match",
                "checked_at": "2026-12-25T10:00:00+00:00"
            },
            {
                "success": True,
                "provider": "gitlab",
                "provider_name": "GitLab",
                "profile_url": "https://gitlab.com/test_username",
                "http_status": 404,
                "status": "not_found",
                "checked_at": "2026-12-25T10:00:00+00:00"
            }
        ]
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_username",
        lambda username: fake_analysis
    )

    result = orchestrator.start_investigation("test_username")

    assert result["success"] is True
    assert result["entity"]["entity_type"] == "username"
    assert result["entity"]["entity_value"] == "test_username"
    assert len(result["investigation"]["findings"]) == 2
    assert result["summary"]["finding_count"] == 2
    assert result["analysis"]["providers_checked"] == 2

def test_start_investigation_handles_username_analysis_failure(monkeypatch):
    fake_analysis = {
        "success": False,
        "username": "test_username",
        "error": "Username analysis failed."
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_username",
        lambda username: fake_analysis
    )

    result = orchestrator.start_investigation("test_username")

    assert result["success"] is False
    assert result["entity"]["entity_type"] == "username"
    assert result["analysis"]["success"] is False
    assert result["analysis"]["error"] == "Username analysis failed."
    assert result["investigation"]["findings"] == []

def test_domain_investigation_creates_ip_entities(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis([
            "93.184.216.34",
            "1.1.1.1"
        ])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: {
            "success": True,
            "ip_address": ip,
            "findings": []
        }
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert len(result["entities"]) == 3
    assert result["summary"]["entity_count"] == 3


def test_domain_investigation_creates_resolves_to_relationships(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis([
            "93.184.216.34",
            "1.1.1.1"
        ])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: {
            "success": True,
            "ip_address": ip,
            "findings": []
        }
    )

    result = orchestrator.start_investigation("example.com")

    relationships = result["investigation"]["relationships"]

    assert len(relationships) == 2
    assert all(
        relationship["relationship_type"] == "resolves_to"
        for relationship in relationships
    )


def test_domain_investigation_removes_duplicate_ip_addresses(monkeypatch):
    analyzed_ips = []

    def fake_ip_analysis(ip):
        analyzed_ips.append(ip)
        return {
            "success": True,
            "ip_address": ip,
            "findings": []
        }

    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis([
            "93.184.216.34",
            "1.1.1.1",
            "93.184.216.34"
        ])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        fake_ip_analysis
    )

    result = orchestrator.start_investigation("example.com")

    assert len(result["entities"]) == 3
    assert len(result["investigation"]["relationships"]) == 2
    assert len(analyzed_ips) == 2


def test_domain_investigation_preserves_dns_finding(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis(["93.184.216.34"])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: {
            "success": True,
            "ip_address": ip,
            "findings": []
        }
    )

    result = orchestrator.start_investigation("example.com")

    findings = result["investigation"]["findings"]

    assert len(findings) == 1
    assert findings[0]["finding_type"] == "domain_dns_resolution"


def test_domain_investigation_adds_ip_findings(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis(["93.184.216.34"])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: make_ip_analysis(
            ip,
            "domain-ip-finding"
        )
    )

    result = orchestrator.start_investigation("example.com")

    findings = result["investigation"]["findings"]

    assert len(findings) == 2
    assert any(
        finding["finding_id"] == "domain-ip-finding"
        for finding in findings
    )


def test_domain_investigation_handles_ip_analysis_failure(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis([
            "93.184.216.34",
            "1.1.1.1"
        ])
    )

    def fake_ip_analysis(ip):
        if ip == "93.184.216.34":
            return {
                "success": False,
                "error": "IP analysis failed."
            }

        return make_ip_analysis(
            ip,
            "successful-ip-finding"
        )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        fake_ip_analysis
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert len(result["investigation"]["entities"]) == 3
    assert len(result["investigation"]["relationships"]) == 2
    assert len(result["ip_analysis_errors"]) == 1
    assert result["ip_analysis_errors"][0]["ip_address"] == "93.184.216.34"
    assert len(result["investigation"]["findings"]) == 2


def test_domain_investigation_records_all_ip_analysis_errors(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis([
            "93.184.216.34",
            "1.1.1.1"
        ])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: {
            "success": False,
            "error": f"Analysis failed for {ip}."
        }
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert len(result["ip_analysis_errors"]) == 2
    assert len(result["investigation"]["findings"]) == 1
    assert result["summary"]["finding_count"] == 1


def test_domain_investigation_returns_ip_analyses(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        lambda domain: make_domain_analysis(["93.184.216.34"])
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        lambda ip: make_ip_analysis(ip)
    )

    result = orchestrator.start_investigation("example.com")

    assert len(result["ip_analyses"]) == 1
    assert result["ip_analyses"][0]["ip_address"] == "93.184.216.34"
    assert result["ip_analyses"][0]["analysis"]["success"] is True

def test_domain_investigation_continues_after_ip_analysis_exception(monkeypatch):
    def mock_domain_analysis(domain):
        return make_domain_analysis([
            "8.8.8.8",
            "1.1.1.1"
        ])

    call_count = 0

    def mock_ip_analysis(ip_address):
        nonlocal call_count
        call_count += 1

        if ip_address == "8.8.8.8":
            raise RuntimeError("Temporary analysis failure.")

        return make_ip_analysis(
            ip_address,
            finding_id="successful-ip-finding"
        )

    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        mock_domain_analysis
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        mock_ip_analysis
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert len(result["entities"]) == 3
    assert len(result["investigation"]["relationships"]) == 2

    assert len(result["ip_analyses"]) == 1
    assert result["ip_analyses"][0]["ip_address"] == "1.1.1.1"

    assert len(result["ip_analysis_errors"]) == 1
    assert result["ip_analysis_errors"][0]["ip_address"] == "8.8.8.8"

def test_domain_investigation_records_exception_details(monkeypatch):
    def mock_domain_analysis(domain):
        return make_domain_analysis(["8.8.8.8"])

    def mock_ip_analysis(ip_address):
        raise RuntimeError("Test exception message.")

    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        mock_domain_analysis
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        mock_ip_analysis
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert len(result["ip_analysis_errors"]) == 1

    error = result["ip_analysis_errors"][0]

    assert error["ip_address"] == "8.8.8.8"
    assert error["error"] == "Test exception message."
    assert error["error_type"] == "RuntimeError"

def test_domain_investigation_handles_empty_dns_results(monkeypatch):
    def mock_domain_analysis(domain):
        return make_domain_analysis([])

    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        mock_domain_analysis
    )

    result = orchestrator.start_investigation("exampl.com")

    assert result["success"] is True
    assert len(result["entities"]) == 1
    assert len(result["investigation"]["relationships"]) == 0
    assert len(result["ip_analyses"]) == 0
    assert len(result["ip_analysis_errors"]) == 0
    assert result["summary"]["entity_count"] == 1

def test_domain_investigation_limits_ip_analyses_to_twenty(monkeypatch):
    ip_addresses = [
        f"192.0.2.{i}"
        for i in range(1, 26)
    ]

    analyzed_ips = []

    def mock_domain_analysis(domain):
        return make_domain_analysis(ip_addresses)

    def mock_ip_analysis(ip_address):
        analyzed_ips.append(ip_address)

        return make_ip_analysis(
            ip_address,
            finding_id=f"finding-{ip_address}"
        )
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        mock_domain_analysis
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        mock_ip_analysis
    )

    result = orchestrator.start_investigation("exampl.com")

    assert result["success"] is True
    assert len(analyzed_ips) == 20
    assert len(result["ip_analyses"]) == 20
    assert len(result["entities"]) == 21
    assert result["ip_addresses_skipped"] == 5
    assert result["ip_analysis_limit"] == 20

def test_domain_investigation_uses_configures_ip_limit(monkeypatch):
    from modules import config

    ip_addresses = [
        f"192.0.2.{i}"
        for i in range(1,6)
    ]

    analyzed_ips = []

    def mock_domain_analysis(domain):
        return make_domain_analysis(ip_addresses)

    def mock_ip_analysis(ip_address):
        analyzed_ips.append(ip_address)

        return make_ip_analysis(
            ip_address,
            finding_id=f"finding-{ip_address}"
        )
    monkeypatch.setattr(
        orchestrator,
        "analyze_domain",
        mock_domain_analysis
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_ip_risk_overview",
        mock_ip_analysis
    )

    monkeypatch.setattr(
        config,
        "MAX_IP_ANALYSES_PER_DOMAIN",
        3
    )

    result = orchestrator.start_investigation("example.com")

    assert result["success"] is True
    assert len(analyzed_ips) == 3
    assert result["ip_analysis_limit"] == 3
    assert result["ip_addresses_skipped"] == 2


def test_start_investigation_handles_email(monkeypatch):
    fake_analysis = {
        "success": True,
        "email": "user@example.com",
        "domain": "example.com",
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

    monkeypatch.setattr(
        orchestrator,
        "analyze_email_address",
        lambda email: fake_analysis
    )

    result = orchestrator.start_investigation(
        "user@example.com"
    )

    assert result["success"] is True
    assert result["entity"]["entity_type"] == "email"
    assert result["entity"]["entity_value"] == "user@example.com"
    assert len(result["investigation"]["findings"]) == 3
    assert result["summary"]["finding_count"] == 3


def test_start_investigation_handles_email_analysis_failure(monkeypatch):
    fake_analysis = {
        "success": False,
        "email": "user@example.com",
        "error": "Email analysis failed."
    }

    monkeypatch.setattr(
        orchestrator,
        "analyze_email_address",
        lambda email: fake_analysis
    )

    result = orchestrator.start_investigation(
        "user@example.com"
    )

    assert result["success"] is False
    assert result["entity"]["entity_type"] == "email"
    assert result["analysis"]["success"] is False
    assert result["analysis"]["error"] == "Email analysis failed."
    assert result["investigation"]["findings"] == []
