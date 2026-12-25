
from modules.findings import build_username_findings


def test_build_username_findings_creates_possible_match():
    analysis = {
        "username": "testuser",
        "results": [
            {
                "success": True,
                "provider": "github",
                "provider_name": "GitHub",
                "profile_url": "https://github.com/testuser",
                "http_status": 200,
                "status": "possible_match",
                "checked_at": "2026-12-25T10:00:00+00:00"
            }
        ]
    }

    findings = build_username_findings(analysis)

    assert len(findings) == 1
    assert findings[0]["entity_type"] == "username"
    assert findings[0]["entity_value"] == "testuser"
    assert findings[0]["finding_type"] == "username_profile_check"
    assert findings[0]["source"] == "GitHub"
    assert findings[0]["evidence_type"] == "direct_observation"
    assert findings[0]["confidence"] == 100.0
    assert findings[0]["severity_score"] == 0


def test_build_username_findings_handles_not_found():
    analysis = {
        "username": "testuser",
        "results": [
            {
                "success": True,
                "provider": "gitlab",
                "provider_name": "GitLab",
                "profile_url": "https://gitlab.com/testuser",
                "http_status": 404,
                "status": "not_found",
                "checked_at": "2026-12-25T10:00:00+00:00"
            }
        ]
    }

    findings = build_username_findings(analysis)

    assert len(findings) == 1
    assert "not found" in findings[0]["title"].lower()


def test_build_username_findings_skips_failed_requests():
    analysis = {
        "username": "testuser",
        "results": [
            {
                "success": False,
                "provider": "github",
                "provider_name": "GitHub",
                "status": "inconclusive",
                "error": "Request timed out."
            }
        ]
    }

    findings = build_username_findings(analysis)

    assert findings == []


def test_build_username_findings_handles_multiple_providers():
    analysis = {
        "username": "testuser",
        "results": [
            {
                "success": True,
                "provider_name": "GitHub",
                "profile_url": "https://github.com/testuser",
                "http_status": 200,
                "status": "possible_match",
                "checked_at": "2026-12-25T10:00:00+00:00"
            },
            {
                "success": True,
                "provider_name": "GitLab",
                "profile_url": "https://gitlab.com/testuser",
                "http_status": 404,
                "status": "not_found",
                "checked_at": "2026-12-25T10:00:00+00:00"
            }
        ]
    }

    findings = build_username_findings(analysis)

    assert len(findings) == 2
    assert findings[0]["source"] == "GitHub"
    assert findings[1]["source"] == "GitLab"


def test_build_username_findings_handles_empty_analysis():
    assert build_username_findings({}) == []


def test_build_username_findings_skips_invalid_results():
    analysis = {
        "username": "testuser",
        "results": [
            None,
            "invalid result",
            {}
        ]
    }

    findings = build_username_findings(analysis)

    assert findings == []
