import importlib

import pytest

from modules import config


def reload_config():
    return importlib.reload(config)


def test_max_ip_analyses_per_domain_default_value(monkeypatch):
    monkeypatch.delenv("TRACE_MAX_IP_ANALYSES_PER_DOMAIN", raising=False)

    reload_config()

    assert config.MAX_IP_ANALYSES_PER_DOMAIN == 20


def test_max_ip_analyses_per_domain_is_positive_integer():
    assert isinstance(config.MAX_IP_ANALYSES_PER_DOMAIN, int)
    assert config.MAX_IP_ANALYSES_PER_DOMAIN > 0


def test_external_request_timeout_default_value(monkeypatch):
    monkeypatch.delenv("TRACE_EXTERNAL_REQUEST_TIMEOUT", raising=False)

    reload_config()

    assert config.EXTERNAL_REQUEST_TIMEOUT == 10


def test_external_request_timeout_is_positive_number():
    assert isinstance(config.EXTERNAL_REQUEST_TIMEOUT, (int, float))
    assert config.EXTERNAL_REQUEST_TIMEOUT > 0


def test_rdap_request_timeout_default_value(monkeypatch):
    monkeypatch.delenv("TRACE_RDAP_REQUEST_TIMEOUT", raising=False)

    reload_config()

    assert config.RDAP_REQUEST_TIMEOUT == 15


def test_rdap_request_timeout_is_positive_number():
    assert isinstance(config.RDAP_REQUEST_TIMEOUT, (int, float))
    assert config.RDAP_REQUEST_TIMEOUT > 0


def test_max_ip_analyses_can_be_overridden(monkeypatch):
    monkeypatch.setenv("TRACE_MAX_IP_ANALYSES_PER_DOMAIN", "30")

    reload_config()

    assert config.MAX_IP_ANALYSES_PER_DOMAIN == 30


def test_external_timeout_can_be_overridden(monkeypatch):
    monkeypatch.setenv("TRACE_EXTERNAL_REQUEST_TIMEOUT", "25")

    reload_config()

    assert config.EXTERNAL_REQUEST_TIMEOUT == 25


def test_rdap_timeout_can_be_overridden(monkeypatch):
    monkeypatch.setenv("TRACE_RDAP_REQUEST_TIMEOUT", "35")

    reload_config()

    assert config.RDAP_REQUEST_TIMEOUT == 35


@pytest.mark.parametrize(
    "setting_name",
    [
        "TRACE_MAX_IP_ANALYSES_PER_DOMAIN",
        "TRACE_EXTERNAL_REQUEST_TIMEOUT",
        "TRACE_RDAP_REQUEST_TIMEOUT",
    ]
)
def test_invalid_integer_configuration_raises_error(
    monkeypatch,
    setting_name
):
    monkeypatch.setenv(setting_name, "abc")

    with pytest.raises(ValueError):
        reload_config()


@pytest.mark.parametrize(
    "setting_name",
    [
        "TRACE_MAX_IP_ANALYSES_PER_DOMAIN",
        "TRACE_EXTERNAL_REQUEST_TIMEOUT",
        "TRACE_RDAP_REQUEST_TIMEOUT",
    ]
)
def test_zero_configuration_raises_error(
    monkeypatch,
    setting_name
):
    monkeypatch.setenv(setting_name, "0")

    with pytest.raises(ValueError):
        reload_config()


@pytest.mark.parametrize(
    "setting_name",
    [
        "TRACE_MAX_IP_ANALYSES_PER_DOMAIN",
        "TRACE_EXTERNAL_REQUEST_TIMEOUT",
        "TRACE_RDAP_REQUEST_TIMEOUT",
    ]
)
def test_negative_configuration_raises_error(
    monkeypatch,
    setting_name
):
    monkeypatch.setenv(setting_name, "-5")

    with pytest.raises(ValueError):
        reload_config()