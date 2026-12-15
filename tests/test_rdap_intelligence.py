import httpx

from modules import rdap_intelligence, config


def test_analyze_rdap_uses_configured_timeout(monkeypatch):
    captured = {}

    class MockResponse:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "events": [],
                "entities": [],
                "nameservers": [],
                "status": []
            }

    def mock_get(url, **kwargs):
        captured["url"] = url
        captured["timeout"] = kwargs.get("timeout")
        return MockResponse()

    monkeypatch.setattr(rdap_intelligence.httpx, "get", mock_get)

    result = rdap_intelligence.analyze_rdap("example.com")

    assert result["success"] is True
    assert captured["timeout"] == config.RDAP_REQUEST_TIMEOUT


def test_analyze_rdap_handles_timeout(monkeypatch):
    def mock_get(url, **kwargs):
        raise httpx.TimeoutException("Request timed out")

    monkeypatch.setattr(rdap_intelligence.httpx, "get", mock_get)

    result = rdap_intelligence.analyze_rdap("example.com")

    assert result["success"] is False
    assert result["error"] == "RDAP request timed out."


def test_analyze_rdap_handles_connection_error(monkeypatch):
    def mock_get(url, **kwargs):
        raise httpx.ConnectError("Connection failed")

    monkeypatch.setattr(rdap_intelligence.httpx, "get", mock_get)

    result = rdap_intelligence.analyze_rdap("example.com")

    assert result["success"] is False
    assert result["error"] == "Could not connect to RDAP service."


def test_analyze_rdap_rejects_invalid_domain():
    result = rdap_intelligence.analyze_rdap("not a domain")

    assert result["success"] is False
    assert result["error"] == "Invalid domain name."


def test_analyze_rdap_handles_not_found(monkeypatch):
    class MockResponse:
        status_code = 404

    def mock_get(url, **kwargs):
        return MockResponse()

    monkeypatch.setattr(rdap_intelligence.httpx, "get", mock_get)

    result = rdap_intelligence.analyze_rdap("example.com")

    assert result["success"] is False
    assert result["error"] == "Domain registration record not found."