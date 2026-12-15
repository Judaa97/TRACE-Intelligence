import pytest

from modules.findings import create_finding, build_ip_findings, calculate_finding_confidence


def test_create_finding_returns_expected_fields():
    finding = create_finding(
        entity_type="ip",
        entity_value="8.8.8.8",
        finding_type="ip_classification",
        title="IP address identified",
        description="Public IPv4 address.",
        source="Python ipaddress",
        evidence_type="direct_observation",
        source_url="https://example.com/source"
    )

    assert finding["entity_type"] == "ip"
    assert finding["entity_value"] == "8.8.8.8"
    assert finding["finding_type"] == "ip_classification"
    assert finding["source"] == "Python ipaddress"
    assert finding["evidence_type"] == "direct_observation"
    assert finding["observed_at"] is None
    assert finding["retrieved_at"] is not None
    assert finding["finding_id"] is not None
    assert finding["source_url"] == "https://example.com/source"

def test_create_findings_rejects_invalid_evidence_type():
    with pytest.raises(ValueError):
        create_finding(
            entity_type="ip",
            entity_value="8.8.8.8",
            finding_type="ip_classification",
            title="Test finding",
            description="Testa description",
            source="Testa source",
            evidence_type="invalid_type"
        )

def test_create_finding_rejects_confidence_above_100():
    with pytest.raises(ValueError):
        create_finding(
            entity_type="ip",
            entity_value="8.8.8.8",
            finding_type="ip_classification",
            title="Test finding",
            description="Test description",
            source="Test source",
            evidence_type="direct_observation",
            confidence=150
        )

def test_create_finding_rejects_negative_confidence():
    with pytest.raises(ValueError):
        create_finding(
            entity_type="ip",
            entity_value="8.8.8.8",
            finding_type="ip_classification",
            title="Test finding",
            description="Test description",
            source="Test source",
            evidence_type="direct_observation",
            confidence=-1
        )

def test_build_ip_findings_creates_basic_ip_finding():
    analysis = {
        "ip_address": "8.8.8.8",
        "basic_analysis": {
            "success": True,
            "version": 4,
            "is_global": True,
            "is_private": False
        }
    }

    findings = build_ip_findings(analysis)

    assert len(findings) == 1
    assert findings[0]["entity_type"] == "ip"
    assert findings[0]["entity_value"] == "8.8.8.8"
    assert findings[0]["finding_type"] == "ip_classification"
    assert findings[0]["observed_at"] is None

def test_build_ip_findings_skips_failed_basic_analysis():
    analysis = {
        "ip_address": "8.8.8.8",
        "basic_analysis": {
            "success": False
        }
    }

    findings = build_ip_findings(analysis)

    assert findings == []

def test_build_ip_findings_returns_empty_list_without_ip():
    analysis = {
        "basic_analysis": {
            "success": True,
            "version": 4
        }
    }

    findings = build_ip_findings(analysis)

    assert findings == []

def test_build_ip_findings_creates_network_finding():
    analysis = {
        "ip_address": "8.8.8.8",
        "network_analysis": {
            "success": True,
            "network_name": "GOGL"
        }
    }

    findings = build_ip_findings(analysis)

    assert len(findings) == 1
    assert findings[0]["finding_type"] == "ip_network"
    assert findings[0]["source"] == "RDAP"
    assert "GOGL" in findings[0]["description"]

def test_build_ip_findings_creates_asn_finding():
    analysis = {
        "ip_address": "8.8.8.8",
        "asn_analysis": {
            "success": True,
            "source": "RIPEstat Data API",
            "asns": [
                {
                    "asn": "AS15169",
                    "holder": "GOOGLE LLC",
                    "announced": True
                }
            ]
        }
    }

    findings = build_ip_findings(analysis)

    assert len(findings) == 1
    assert findings[0]["finding_type"] == "ip_asn"
    assert findings[0]["source"] == "RIPEstat Data API"
    assert "AS15169" in findings[0]["description"]

def test_build_ip_findings_creates_threat_finding():
    analysis = {
        "ip_address": "8.8.8.8",
        "threat_analysis": {
            "success": True,
            "abuse_confidence_score": 25,
            "last_reported_at": "2026-12-10T12:00:00+00:00"
        }
    }

    findings = build_ip_findings(analysis)

    assert len(findings) == 1
    assert findings[0]["finding_type"] == "ip_threat_intelligence"
    assert findings[0]["source"] == "AbuseIPDB"
    assert "25/100" in findings[0]["description"]
    assert findings[0]["observed_at"] == "2026-12-10T12:00:00+00:00"

def test_confidence_for_python_ipaddress():
    assert calculate_finding_confidence("Python ipaddress") == 100.0


def test_confidence_for_rdap():
    assert calculate_finding_confidence("RDAP") == 90.0


def test_confidence_for_ripestat():
    assert calculate_finding_confidence("RIPEstat Data API") == 90.0


def test_confidence_for_abuseipdb():
    assert calculate_finding_confidence("AbuseIPDB") == 85.0

def test_confidence_for_unknown_source():
    assert calculate_finding_confidence("Unknown source") is None

def test_manual_confidence_overrides_source_default():
    finding = create_finding(
        entity_type="ip",
        entity_value="8.8.8.8",
        finding_type="ip_classification",
        title="Test finding",
        description="Test description",
        source="RDAP",
        evidence_type="direct_observation",
        confidence=75
    )

    assert finding["confidence"] == 75

def test_create_finding_has_default_severity():
    finding = create_finding(
        entity_type="ip",
        entity_value="8.8.8.8",
        finding_type="test",
        title="Test finding",
        description="Testing default severity",
        source="Test",
        evidence_type="direct_observation"
    )

    assert finding["severity_score"] is None
    assert finding["severity"] == "informational"


def test_create_finding_classifies_severity():
    finding = create_finding(
        entity_type="ip",
        entity_value="8.8.8.8",
        finding_type="test",
        title="Test finding",
        description="Testing high severity",
        source="Test",
        evidence_type="direct_observation",
        severity_score=85
    )

    assert finding["severity_score"] == 85
    assert finding["severity"] == "high"