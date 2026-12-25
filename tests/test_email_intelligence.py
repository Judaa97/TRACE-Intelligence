
from modules import email_intelligence


def test_query_dns_record_returns_records(monkeypatch):
    class FakeAnswer:
        def to_text(self):
            return "mail.example.com."

    def fake_resolve(*args, **kwargs):
        return [FakeAnswer()]

    monkeypatch.setattr(
        email_intelligence.dns.resolver,
        "resolve",
        fake_resolve
    )

    result = email_intelligence.query_dns_record(
        "example.com",
        "MX"
    )

    assert result["success"] is True
    assert result["records"] == ["mail.example.com."]
    assert result["record_count"] == 1


def test_query_dns_record_handles_missing_record(monkeypatch):
    import dns.resolver

    def fake_resolve(*args, **kwargs):
        raise dns.resolver.NoAnswer

    monkeypatch.setattr(
        email_intelligence.dns.resolver,
        "resolve",
        fake_resolve
    )

    result = email_intelligence.query_dns_record(
        "example.com",
        "MX"
    )

    assert result["success"] is True
    assert result["records"] == []
    assert result["status"] == "not_found"


def test_query_dns_record_handles_timeout(monkeypatch):
    import dns.exception

    def fake_resolve(*args, **kwargs):
        raise dns.exception.Timeout

    monkeypatch.setattr(
        email_intelligence.dns.resolver,
        "resolve",
        fake_resolve
    )

    result = email_intelligence.query_dns_record(
        "example.com",
        "MX"
    )

    assert result["success"] is False
    assert result["status"] == "timeout"


def test_analyze_email_domain_detects_records(monkeypatch):
    def fake_query(record_name, record_type):
        if record_type == "MX":
            return {
                "success": True,
                "records": ["10 mail.example.com"],
                "record_count": 1
            }

        if record_name == "example.com":
            return {
                "success": True,
                "records": [
                    "v=spf1 include:_spf.example.com -all"
                ],
                "record_count": 1
            }

        if record_name == "_dmarc.example.com":
            return {
                "success": True,
                "records": [
                    "v=DMARC1; p=reject"
                ],
                "record_count": 1
            }

    monkeypatch.setattr(
        email_intelligence,
        "query_dns_record",
        fake_query
    )

    result = email_intelligence.analyze_email_domain(
        "example.com"
    )

    assert result["success"] is True
    assert result["mx"]["configured"] is True
    assert result["spf"]["configured"] is True
    assert result["dmarc"]["configured"] is True


def test_analyze_email_domain_rejects_invalid_domain():
    result = email_intelligence.analyze_email_domain(
        "not a domain"
    )

    assert result["success"] is False
    assert result["error"] == "Invalid email domain."


def test_analyze_email_address_extracts_domain(monkeypatch):
    fake_analysis = {
        "success": True,
        "domain": "example.com",
        "mx": {"configured": True},
        "spf": {"configured": True},
        "dmarc": {"configured": True}
    }

    monkeypatch.setattr(
        email_intelligence,
        "analyze_email_domain",
        lambda domain: fake_analysis
    )

    result = email_intelligence.analyze_email_address(
        "user@example.com"
    )

    assert result["success"] is True
    assert result["email"] == "user@example.com"
    assert result["domain"] == "example.com"
    assert result["analysis"] == fake_analysis


def test_analyze_email_address_rejects_invalid_email():
    result = email_intelligence.analyze_email_address(
        "not-an-email"
    )

    assert result["success"] is False
    assert result["error"] == "Invalid email address."
