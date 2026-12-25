import pytest

from modules.input_classifier import classify_input

def test_classifies_ipv4_address():
    result = classify_input("8.8.8.8")

    assert result["type"] == "ip"
    assert result["valid"] is True

def test_classifies_ipv6_address():
    result = classify_input("2001:4860:4860::8888")
    
    assert result["type"] == "ip"
    assert result["valid"] is True

def test_classifies_email():
    result = classify_input("analyst@example.com")

    assert result["type"] == "email"
    assert result["valid"] is True
    assert result["value"] == "analyst@example.com"

def test_normalizes_email_domain():
    result = classify_input("analyst@EXAMPLE.COM")

    assert result["value"] == "analyst@example.com"

def test_classifies_domain():
    result = classify_input("EXAMPLE.COM")

    assert result["type"] == "domain"
    assert result["valid"] is True
    assert result["value"] == "example.com"

def test_classifies_username():
    result = classify_input("analyst_01")

    assert result["type"] == "username"
    assert result["valid"] is True
    assert result["value"] == "analyst_01"

def test_strips_surrounding_whitespace():
    result = classify_input(" analyst_01 ")

    assert result["type"] == "username"
    assert result["value"] == "analyst_01"

def test_rejects_empty_input():
    result = classify_input("")

    assert result["type"] == "unknown"
    assert result["valid"] is False

@pytest.mark.parametrize(
        "value",
        [None, 123, 8.5, [], {}, True]
    )
def test_rejects_non_string_input(value):
    result = classify_input(value)

    assert result["type"] == "unknown"
    assert result["valid"] is False

def test_rejects_unsupported_input():
    result = classify_input("invalid input!")

    assert result["type"] == "unknown"
    assert result["valid"] is False

def test_rejects_malformed_email():
    result = classify_input("analyst@")

    assert result["type"] == "unknown"
    assert result["valid"] is False