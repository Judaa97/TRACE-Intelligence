from modules.ip_threat_intelligence import classify_threat_level, interpret_threat_data


def test_unknown_score():
    assert classify_threat_level(None) == "unknown"


def test_no_reports():
    assert classify_threat_level(0) == "no_reports"


def test_low_threat():
    assert classify_threat_level(10) == "low"


def test_medium_threat():
    assert classify_threat_level(50) == "medium"


def test_high_threat():
    assert classify_threat_level(75) == "high"


def test_maximum_threat():
    assert classify_threat_level(100) == "high"

def test_interpretation_without_score():
    data = {
        "abuseConfidenceScore": None,
        "totalReports": 0,
        "numDistinctUsers": 0
    }

    result = interpret_threat_data(data)

    assert "cannot be assessed" in result


def test_interpretation_without_reports():
    data = {
        "abuseConfidenceScore": 0,
        "totalReports": 0,
        "numDistinctUsers": 0
    }

    result = interpret_threat_data(data)

    assert "No abuse reports were found" in result
    assert "does not prove" in result

def test_analyze_ip_threat_uses_configured_timeout(monkeypatch):
    from modules import config, ip_threat_intelligence

    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-api-key")

    captured = {}

    class MockResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "data": {
                    "abuseConfidenceScore": 10,
                    "totalReports": 2,
                    "numDistinctUsers": 2
                }
            }

    def mock_get(url, **kwargs):
        captured["timeout"] = kwargs.get("timeout")
        return MockResponse()

    monkeypatch.setattr(ip_threat_intelligence.httpx, "get", mock_get)

    result = ip_threat_intelligence.analyze_ip_threat("8.8.8.8")

    assert result["success"] is True
    assert captured["timeout"] == config.EXTERNAL_REQUEST_TIMEOUT


def test_analyze_ip_threat_handles_timeout(monkeypatch):
    import httpx
    from modules import ip_threat_intelligence

    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-api-key")

    def mock_get(url, **kwargs):
        raise httpx.TimeoutException("Request timed out")

    monkeypatch.setattr(ip_threat_intelligence.httpx, "get", mock_get)

    result = ip_threat_intelligence.analyze_ip_threat("8.8.8.8")

    assert result["success"] is False
    assert result["error"] == "AbuseIPDB request timed out."