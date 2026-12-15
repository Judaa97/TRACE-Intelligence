from modules.ip_risk_overview import (
    calculate_coverage,
    generate_warnings,
    generate_overall_assessment
)


def test_coverage_with_three_available_sources():
    data = {
        "basic_analysis": {"success": True},
        "network_analysis": {"success": True},
        "asn_analysis": {"success": True},
        "threat_analysis": {"success": False}
    }

    result = calculate_coverage(data)

    assert result["available_sources"] == 3
    assert result["total_sources"] == 4
    assert result["coverage"] == "3/4"


def test_generate_warning_for_missing_threat_data():
    data = {
        "basic_analysis": {"success": True},
        "network_analysis": {"success": True},
        "asn_analysis": {"success": True},
        "threat_analysis": {
            "success": False,
            "error": "API key missing"
        }
    }

    warnings = generate_warnings(data)

    assert len(warnings) == 1
    assert "API key missing" in warnings[0]


def test_incomplete_threat_data_prevents_overall_assessment():
    data = {
        "basic_analysis": {"success": True},
        "threat_analysis": {"success": False}
    }

    result = generate_overall_assessment(data)

    assert "incomplete" in result
    assert "cannot be made" in result

from unittest.mock import patch


def test_successful_ip_risk_overview():
    mock_analysis = {
        "success": True,
        "ip_address": "8.8.8.8",
        "basic_analysis": {"success": True},
        "network_analysis": {"success": True},
        "asn_analysis": {"success": True},
        "threat_analysis": {
            "success": True,
            "threat_level": "no_reports"
        }
    }

    with patch(
        "modules.ip_risk_overview.analyze_ip_full",
        return_value=mock_analysis
    ):
        from modules.ip_risk_overview import analyze_ip_risk_overview

        result = analyze_ip_risk_overview("8.8.8.8")

    assert result["success"] is True
    assert result["ip_address"] == "8.8.8.8"
    assert result["coverage"]["coverage"] == "4/4"
    assert result["overall_assessment"]
    assert result["warnings"] == []


def test_failed_ip_risk_overview():
    mock_analysis = {
        "success": False,
        "error": "Invalid IP address"
    }

    with patch(
        "modules.ip_risk_overview.analyze_ip_full",
        return_value=mock_analysis
    ):
        from modules.ip_risk_overview import analyze_ip_risk_overview

        result = analyze_ip_risk_overview("invalid-ip")

    assert result["success"] is False
    assert result["ip_address"] == "invalid-ip"
    assert result["error"] == "Invalid IP address"
    assert result["analyzed_at"]