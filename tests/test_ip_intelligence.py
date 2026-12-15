from modules import ip_intelligence, config


def test_analyze_ip_network_uses_configured_rdap_timeout(monkeypatch):
    captured = {}

    class MockResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "name": "Google LLC",
                "handle": "NET-8-8-8-0-1",
                "startAddress": "8.8.8.0",
                "endAddress": "8.8.8.255",
                "country": "US",
                "type": "DIRECT ALLOCATION",
                "status": []
            }

    def mock_get(url, **kwargs):
        captured["timeout"] = kwargs.get("timeout")
        return MockResponse()

    monkeypatch.setattr(ip_intelligence.httpx, "get", mock_get)

    result = ip_intelligence.analyze_ip_network("8.8.8.8")

    assert result["success"] is True
    assert captured["timeout"] == config.RDAP_REQUEST_TIMEOUT


def test_analyze_asn_uses_configured_timeout_for_all_requests(monkeypatch):
    captured_timeouts = []

    class MockResponse:
        def __init__(self, data):
            self.data = data

        def raise_for_status(self):
            pass

        def json(self):
            return self.data

    def mock_get(url, **kwargs):
        captured_timeouts.append(kwargs.get("timeout"))

        if "network-info" in url:
            return MockResponse({
                "status": "ok",
                "data": {
                    "asns": [15169],
                    "prefix": "8.8.8.0/24"
                }
            })

        if "as-overview" in url:
            return MockResponse({
                "data": {
                    "holder": "Google LLC",
                    "announced": True
                }
            })

        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(ip_intelligence.httpx, "get", mock_get)

    result = ip_intelligence.analyze_asn("8.8.8.8")

    assert result["success"] is True
    assert len(captured_timeouts) == 2
    assert all(
        timeout == config.EXTERNAL_REQUEST_TIMEOUT
        for timeout in captured_timeouts
    )


def test_analyze_ip_network_handles_timeout(monkeypatch):
    import httpx

    def mock_get(url, **kwargs):
        raise httpx.TimeoutException("Request timed out")

    monkeypatch.setattr(ip_intelligence.httpx, "get", mock_get)

    result = ip_intelligence.analyze_ip_network("8.8.8.8")

    assert result["success"] is False
    assert result["error"] == "RDAP request timed out."


def test_analyze_asn_handles_timeout(monkeypatch):
    import httpx

    def mock_get(url, **kwargs):
        raise httpx.TimeoutException("Request timed out")

    monkeypatch.setattr(ip_intelligence.httpx, "get", mock_get)

    result = ip_intelligence.analyze_asn("8.8.8.8")

    assert result["success"] is False
    assert result["error"] == "RIPEstat request timed out."