
import httpx
import pytest

from modules import username_intelligence


def make_response(status_code):
    return httpx.Response(
        status_code=status_code,
        request=httpx.Request(
            "GET",
            "https://github.com/testuser"
        )
    )


def test_github_profile_returns_possible_match(monkeypatch):
    monkeypatch.setattr(
        "modules.username_intelligence.httpx.get",
        lambda *args, **kwargs: make_response(200)
    )

    result = username_intelligence.check_username_on_provider(
        "testuser",
        "github"
    )

    assert result["success"] is True
    assert result["status"] == "possible_match"
    assert result["http_status"] == 200


def test_github_profile_returns_not_found(monkeypatch):
    monkeypatch.setattr(
        "modules.username_intelligence.httpx.get",
        lambda *args, **kwargs: make_response(404)
    )

    result = username_intelligence.check_username_on_provider(
        "testuser",
        "github"
    )

    assert result["status"] == "not_found"


@pytest.mark.parametrize("status_code", [403, 429, 500])
def test_unexpected_http_status_is_inconclusive(
    monkeypatch,
    status_code
):
    monkeypatch.setattr(
        "modules.username_intelligence.httpx.get",
        lambda *args, **kwargs: make_response(status_code)
    )

    result = username_intelligence.check_username_on_provider(
        "testuser",
        "github"
    )

    assert result["status"] == "inconclusive"


def test_rejects_invalid_username():
    result = username_intelligence.check_username_on_provider(
        "invalid username!",
        "github"
    )

    assert result["success"] is False


def test_rejects_unsupported_provider():
    result = username_intelligence.check_username_on_provider(
        "testuser",
        "unknown"
    )

    assert result["success"] is False


def test_handles_timeout(monkeypatch):
    def raise_timeout(*args, **kwargs):
        raise httpx.TimeoutException("Request timed out.")

    monkeypatch.setattr(
        "modules.username_intelligence.httpx.get",
        raise_timeout
    )

    result = username_intelligence.check_username_on_provider(
        "testuser",
        "github"
    )

    assert result["success"] is False
    assert result["status"] == "inconclusive"
    assert result["error_type"] == "TimeoutException"


def test_handles_connection_error(monkeypatch):
    def raise_error(*args, **kwargs):
        raise httpx.ConnectError("Connection failed.")

    monkeypatch.setattr(
        "modules.username_intelligence.httpx.get",
        raise_error
    )

    result = username_intelligence.check_username_on_provider(
        "testuser",
        "github"
    )

    assert result["success"] is False
    assert result["status"] == "inconclusive"
    assert result["error_type"] == "ConnectError"


def test_analyze_username_checks_all_providers(monkeypatch):
    monkeypatch.setattr(
        "modules.username_intelligence.httpx.get",
        lambda *args, **kwargs: make_response(200)
    )

    result = username_intelligence.analyze_username("testuser")

    assert result["success"] is True
    assert result["providers_checked"] == 2
    assert result["possible_matches"] == 2
    assert len(result["results"]) == 2


def test_analyze_username_rejects_invalid_input():
    result = username_intelligence.analyze_username(
        "invalid username!"
    )

    assert result["success"] is False
