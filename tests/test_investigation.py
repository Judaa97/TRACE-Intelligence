import pytest
from modules.investigation import create_investigation, add_entity, remove_entity, add_finding, remove_finding, updated_investigation_status, generate_investigation_summary, add_relationship

def make_test_finding(finding_id="finding-test-001", **overrides):
    finding = {
        "finding_id": finding_id,
        "entity_type": "ip",
        "entity_value": "8.8.8.8",
        "finding_type": "ip_classification",
        "title": "Test finding",
        "description": "Test finding description.",
        "source": "Test source",
        "evidence_type": "direct_observation",
        "severity": "informational",
    }

    finding.update(overrides)
    return finding

def test_create_investigation_returns_correct_structure():
    investigation = create_investigation(
        title="Suspicious IP investigation",
        description="Investigating a potentially malicious IP address."
    )

    assert investigation["title"] == "Suspicious IP investigation"
    assert investigation["description"] == (
        "Investigating a potentially malicious IP address."
    )
    assert investigation["status"] == "open"
    assert investigation["entities"] == []
    assert investigation["findings"] == []
    assert investigation["investigation_id"] is not None
    assert investigation["created_at"] is not None
    assert investigation["updated_at"] is not None


def test_each_investigation_gets_unique_id():
    first = create_investigation(title="Investigation 1")
    second = create_investigation(title="Investigation 2")

    assert first["investigation_id"] != second["investigation_id"]


def test_investigation_can_be_created_without_description():
    investigation = create_investigation(
        title="Test investigation"
    )

    assert investigation["description"] is None

def test_add_entity_to_investigation():
    investigation = create_investigation(
        title= "IP investigation"
    )

    entity = add_entity(
        investigation,
        entity_type="ip",
        entity_value="8.8.8.8"
    )

    assert entity["entity_type"] == "ip"
    assert entity["entity_value"] == "8.8.8.8"
    assert entity["entity_id"] is not None
    assert entity["added_at"] is not None
    assert len(investigation["entities"]) == 1

def test_multiple_entities_can_be_added():
    investigation = create_investigation(
        title="Multi-entity investigation"
    )

    add_entity(investigation, "ip", "8.8.8.8")
    add_entity(investigation, "domain", "example.com")

    assert len(investigation["entities"]) == 2

def test_each_entity_gets_unique_id():
    investigation = create_investigation(
        title="Entity ID test"
    )

    first = add_entity(investigation, "ip", "8.8.8.8")
    second = add_entity(investigation, "ip", "1.1.1.1")

    assert first["entity_id"] != second["entity_id"]

def test_adding_entity_updates_investigation_timestamp():
    investigation = create_investigation(
        title="Timestamp test"
    )

    previous_timestamp = investigation["updated_at"]

    add_entity(investigation, "ip", "8.8.8.8")

    assert investigation["updated_at"] >= previous_timestamp

def test_remove_entity_from_investigation():
    investigation = create_investigation(
        title="Removal test"
    )

    entity = add_entity(investigation, "ip", "8.8.8.8")

    result = remove_entity(
        investigation,
        entity["entity_id"]
    )

    assert result is True
    assert len(investigation["entities"]) == 0

def test_remove_nonexistent_entity_returns_false():
    investigation = create_investigation(
        title="Missing entity test"
    )

    result = remove_entity(
        investigation,
        "nonexistent-id"
    )

    assert result is False

def test_remove_entity_updates_timestamp():
    investigation = create_investigation(
        title="Timestamp removal test"
    )

    entity = add_entity(investigation, "ip", "8.8.8.8")

    previous_timestamp = investigation["updated_at"]

    result = remove_entity(
        investigation,
        entity["entity_id"]
    )

    assert result is True
    assert investigation["updated_at"] >= previous_timestamp

def test_remove_on_entity_keeps_other_entities():
    investigation = create_investigation(
        title="Multiple entity removal test"
    )

    first = add_entity(investigation, "ip", "8.8.8.8")
    second = add_entity(investigation, "domain", "example.com")

    remove_entity(investigation, first["entity_id"])

    assert len(investigation["entities"]) == 1
    assert investigation["entities"][0]["entity_id"] == second["entity_id"]

def test_add_finding_to_investigation():
    investigation = create_investigation(
        title="Finding test"
    )

    finding = make_test_finding(
        "test-finding-001",
        title="Public IP address identified",
        severity="informational"
    )

    result = add_finding(investigation, finding)

    assert result == finding
    assert len(investigation["findings"]) == 1
    assert investigation["findings"][0]["finding_id"] == (
        "test-finding-001"
    )


def test_multiple_findings_can_be_added():
    investigation = create_investigation(
        title="Multiple findings test"
    )

    first_finding = make_test_finding(
        "finding-001",
        title="First finding"
    )

    second_finding = make_test_finding(
        "finding-002",
        title="Second finding"
    )

    add_finding(investigation, first_finding)
    add_finding(investigation, second_finding)

    assert len(investigation["findings"]) == 2


def test_add_finding_updates_investigation_timestamp():
    investigation = create_investigation(
        title="Finding timestamp test"
    )

    previous_timestamp = investigation["updated_at"]

    finding = make_test_finding(
        "finding-003",
        title="Timestamp test finding"
    )

    add_finding(investigation, finding)

    assert investigation["updated_at"] >= previous_timestamp   

def test_remove_finding_from_investigation():
    investigation = create_investigation(
        title="Finding removal test"
    )

    finding = make_test_finding(
        "finding-001",
        title="Test finding"
    )

    add_finding(investigation, finding)

    result = remove_finding(
        investigation,
        "finding-001"
    )

    assert result is True
    assert len(investigation["findings"]) == 0


def test_remove_nonexistent_finding_returns_false():
    investigation = create_investigation(
        title="Missing finding test"
    )

    result = remove_finding(
        investigation,
        "nonexistent-id"
    )

    assert result is False


def test_remove_finding_keeps_other_findings():
    investigation = create_investigation(
        title="Multiple finding removal test"
    )

    first = make_test_finding(
        "finding-001",
        title="First finding"
    )

    second = make_test_finding(
        "finding-002",
        title="Second finding"
    )

    add_finding(investigation, first)
    add_finding(investigation, second)

    remove_finding(investigation, "finding-001")

    assert len(investigation["findings"]) == 1
    assert investigation["findings"][0]["finding_id"] == "finding-002"


def test_remove_finding_updates_timestamp():
    investigation = create_investigation(
        title="Finding timestamp removal test"
    )

    finding = make_test_finding(
        "finding-003",
        title="Timestamp test"
    )

    add_finding(investigation, finding)

    previous_timestamp = investigation["updated_at"]

    result = remove_finding(
        investigation,
        "finding-003"
    )

    assert result is True
    assert investigation["updated_at"] >= previous_timestamp

def test_update_investigation_status():
    investigation = create_investigation(
        title="Status test"
    )

    result = updated_investigation_status(
        investigation,
        "in_progress"
    )

    assert result["status"] == "in_progress"

def test_all_allowed_statuses_are_accepted():
    allowed_statuses =[
        "open",
        "in_progress",
        "completed",
        "archived"
    ]

    for status in allowed_statuses:
        investigation = create_investigation(
            title="Allowed status test"
        )

        updated_investigation_status(
            investigation,
            status
        )

        assert investigation["status"] == status

def test_invalid_status_is_rejected():
    investigation = create_investigation(
        title="Invalid status test"
    )

    try:
        updated_investigation_status(
            investigation,
            "unknown"
        )
        assert False, "Expected ValueError"
    except ValueError:
        pass

def test_status_update_changes_timestamp():
    investigation = create_investigation(
        title="Status timestam test"
    )

    previous_timestamp = investigation["updated_at"]

    updated_investigation_status(
        investigation,
        "completed"
    )

    assert investigation["updated_at"] >= previous_timestamp

def test_generate_investigation_summary():
    investigation = create_investigation(
        title="Summary test"
    )

    add_entity(investigation, "ip", "8.8.8.8")
    add_entity(investigation, "domain", "example.com")

    add_finding(
        investigation,
        make_test_finding("finding-001", severity="high")
    )

    add_finding(
        investigation,
        make_test_finding("finding-002", severity="medium")
    )

    summary = generate_investigation_summary(investigation)

    assert summary["title"] == "Summary test"
    assert summary["status"] == "open"
    assert summary["entity_count"] == 2
    assert summary["finding_count"] == 2
    assert summary["severity_counts"]["high"] == 1
    assert summary["severity_counts"]["medium"] == 1


def test_summary_counts_all_severity_levels():
    investigation = create_investigation(
        title="Severity summary test"
    )

    severities = [
        "informational",
        "low",
        "medium",
        "high",
        "critical",
        "unknown"
    ]

    for index, severity in enumerate(severities):
        finding = make_test_finding(
            f"finding-{index}",
            severity=severity
        )
        add_finding(investigation, finding)

    summary = generate_investigation_summary(investigation)

    for severity in severities:
        assert summary["severity_counts"][severity] == 1


def test_summary_handles_missing_severity():
    investigation = create_investigation(
        title="Missing severity test"
    )

    finding = make_test_finding(
        "finding-001",
        title="Finding without severity"
    )

    finding.pop("severity")

    add_finding(investigation, finding)

    summary = generate_investigation_summary(investigation)

    assert summary["severity_counts"]["unknown"] == 1


def test_empty_investigation_summary():
    investigation = create_investigation(
        title="Empty investigation"
    )

    summary = generate_investigation_summary(investigation)

    assert summary["entity_count"] == 0
    assert summary["finding_count"] == 0
    assert all(
        count == 0
        for count in summary["severity_counts"].values()
    )


def test_empty_investigation_title_is_rejected():
    import pytest

    with pytest.raises(ValueError):
        create_investigation(title="")


def test_whitespace_only_investigation_title_is_rejected():
    import pytest

    with pytest.raises(ValueError):
        create_investigation(title="   ")


def test_non_string_investigation_title_is_rejected():
    import pytest

    with pytest.raises(ValueError):
        create_investigation(title=123)


def test_invalid_entity_type_is_rejected():
    import pytest

    investigation = create_investigation(
        title="Invalid entity test"
    )

    with pytest.raises(ValueError):
        add_entity(investigation, "phone", "123456789")


def test_empty_entity_value_is_rejected():
    import pytest

    investigation = create_investigation(
        title="Empty entity test"
    )

    with pytest.raises(ValueError):
        add_entity(investigation, "ip", "")


def test_whitespace_entity_value_is_rejected():
    import pytest

    investigation = create_investigation(
        title="Whitespace entity test"
    )

    with pytest.raises(ValueError):
        add_entity(investigation, "domain", "   ")


def test_non_string_entity_value_is_rejected():
    import pytest

    investigation = create_investigation(
        title="Invalid value type test"
    )

    with pytest.raises(ValueError):
        add_entity(investigation, "ip", 123)


def test_all_allowed_entity_types_are_accepted():
    investigation = create_investigation(
        title="Allowed entity types test"
    )

    allowed_entities = [
        ("ip", "8.8.8.8"),
        ("domain", "example.com"),
        ("email", "test@example.com"),
        ("username", "testuser")
    ]

    for entity_type, entity_value in allowed_entities:
        add_entity(
            investigation,
            entity_type,
            entity_value
        )

    assert len(investigation["entities"]) == 4


def test_add_entity_rejects_duplicate():
    import pytest
    from modules.investigation import create_investigation, add_entity

    investigation = create_investigation("Test investigation")
    add_entity(investigation, "ip", "8.8.8.8")

    with pytest.raises(ValueError, match="Entity already exists"):
        add_entity(investigation, "ip", "8.8.8.8")


def test_add_entity_rejects_case_insensitive_duplicate():
    import pytest
    from modules.investigation import create_investigation, add_entity

    investigation = create_investigation("Test investigation")
    add_entity(investigation, "domain", "Example.com")

    with pytest.raises(ValueError, match="Entity already exists"):
        add_entity(investigation, "domain", "example.COM")


def test_add_entity_allows_same_value_with_different_type():
    from modules.investigation import create_investigation, add_entity

    investigation = create_investigation("Test investigation")

    add_entity(investigation, "username", "example")
    add_entity(investigation, "domain", "example")

    assert len(investigation["entities"]) == 2


def test_add_entity_duplicate_does_not_modify_existing_entity():
    import pytest
    from modules.investigation import create_investigation, add_entity

    investigation = create_investigation("Test investigation")
    original = add_entity(investigation, "ip", "8.8.8.8")

    with pytest.raises(ValueError):
        add_entity(investigation, "ip", "8.8.8.8")

    assert len(investigation["entities"]) == 1
    assert investigation["entities"][0] == original


def test_add_finding_rejects_non_dictionary():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")

    with pytest.raises(ValueError, match="Finding must be a dictionary"):
        add_finding(investigation, "invalid")


def test_add_finding_rejects_missing_finding_id():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")
    finding = {"title": "Test finding"}

    with pytest.raises(ValueError, match="valid finding_id"):
        add_finding(investigation, finding)


def test_add_finding_rejects_empty_finding_id():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")
    finding = {"finding_id": "   "}

    with pytest.raises(ValueError, match="valid finding_id"):
        add_finding(investigation, finding)


def test_add_finding_rejects_duplicate_finding_id():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")
    finding = make_test_finding(
        "finding-001",
        title="Test finding"
    )

    add_finding(investigation, finding)

    with pytest.raises(ValueError, match="Finding already exists"):
        add_finding(investigation, finding)

    assert len(investigation["findings"]) == 1


def test_add_finding_invalid_input_does_not_update_timestamp():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")
    original_timestamp = investigation["updated_at"]

    with pytest.raises(ValueError):
        add_finding(investigation, {"title": "Missing ID"})

    assert investigation["updated_at"] == original_timestamp
    assert investigation["findings"] == []


def test_add_finding_duplicate_does_not_update_timestamp():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")

    finding = make_test_finding(
        "finding-001",
        title="Test finding"
    )

    add_finding(investigation, finding)
    original_timestamp = investigation["updated_at"]

    with pytest.raises(ValueError, match="Finding already exists"):
        add_finding(investigation, finding)

    assert investigation["updated_at"] == original_timestamp
    assert len(investigation["findings"]) == 1


def test_add_finding_rejects_missing_required_fields():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")

    finding = {
        "finding_id": "finding-001",
        "title": "Test finding"
    }

    with pytest.raises(ValueError, match="missing required fields"):
        add_finding(investigation, finding)

    assert investigation["findings"] == []


def test_add_finding_accepts_all_required_fields():
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")

    finding = {
        "finding_id": "finding-001",
        "entity_type": "ip",
        "entity_value": "8.8.8.8",
        "finding_type": "ip_classification",
        "title": "IP address characteristics identified",
        "description": "Global IPv4 address.",
        "source": "Python ipaddress",
        "evidence_type": "direct_observation"
    }

    result = add_finding(investigation, finding)

    assert result == finding
    assert len(investigation["findings"]) == 1


def test_add_finding_reports_all_missing_fields():
    import pytest
    from modules.investigation import create_investigation, add_finding

    investigation = create_investigation("Test investigation")

    with pytest.raises(ValueError) as error:
        add_finding(investigation, {
            "finding_id": "finding-001"
        })

    message = str(error.value)

    assert "entity_type" in message
    assert "entity_value" in message
    assert "finding_type" in message
    assert "evidence_type" in message

def test_add_relationship_creates_relationship():
    investigation = create_investigation("Relationship test")

    domain = add_entity(
        investigation,
        "domain",
        "example.com"
    )

    ip = add_entity(
        investigation,
        "ip",
        "93.184.216.34"
    )

    relationship = add_relationship(
        investigation,
        domain["entity_id"],
        ip["entity_id"],
        "resolves_to",
        description="Domain resolves to IP address.",
        source="System DNS resolver"
    )

    assert relationship["relationship_type"] == "resolves_to"
    assert relationship["source_entity_id"] == domain["entity_id"]
    assert relationship["target_entity_id"] == ip["entity_id"]
    assert relationship["evidence_type"] == "direct_observation"
    assert len(investigation["relationships"]) == 1


def test_add_relationship_rejects_invalid_relationship_type():
    investigation = create_investigation("Relationship test")

    first = add_entity(investigation, "domain", "example.com")
    second = add_entity(investigation, "ip", "93.184.216.34")

    with pytest.raises(ValueError, match="Invalid relationship type"):
        add_relationship(
            investigation,
            first["entity_id"],
            second["entity_id"],
            "invalid_type"
        )


def test_add_relationship_rejects_invalid_evidence_type():
    investigation = create_investigation("Relationship test")

    first = add_entity(investigation, "domain", "example.com")
    second = add_entity(investigation, "ip", "93.184.216.34")

    with pytest.raises(ValueError, match="Invalid evidence type"):
        add_relationship(
            investigation,
            first["entity_id"],
            second["entity_id"],
            "resolves_to",
            evidence_type="unverified"
        )


def test_add_relationship_rejects_self_relationship():
    investigation = create_investigation("Relationship test")

    entity = add_entity(investigation, "domain", "example.com")

    with pytest.raises(ValueError, match="cannot have a relationship with itself"):
        add_relationship(
            investigation,
            entity["entity_id"],
            entity["entity_id"],
            "associated_with"
        )


def test_add_relationship_rejects_missing_entity():
    investigation = create_investigation("Relationship test")

    entity = add_entity(investigation, "domain", "example.com")

    with pytest.raises(ValueError, match="Both entities must exist"):
        add_relationship(
            investigation,
            entity["entity_id"],
            "missing-entity-id",
            "resolves_to"
        )


def test_add_relationship_rejects_duplicate_relationship():
    investigation = create_investigation("Relationship test")

    domain = add_entity(investigation, "domain", "example.com")
    ip = add_entity(investigation, "ip", "93.184.216.34")

    add_relationship(
        investigation,
        domain["entity_id"],
        ip["entity_id"],
        "resolves_to"
    )

    with pytest.raises(ValueError, match="Relationship already exists"):
        add_relationship(
            investigation,
            domain["entity_id"],
            ip["entity_id"],
            "resolves_to"
        )


def test_add_relationship_updates_investigation_timestamp():
    investigation = create_investigation("Relationship test")

    domain = add_entity(investigation, "domain", "example.com")
    ip = add_entity(investigation, "ip", "93.184.216.34")

    previous_timestamp = investigation["updated_at"]

    add_relationship(
        investigation,
        domain["entity_id"],
        ip["entity_id"],
        "resolves_to"
    )

    assert investigation["updated_at"] >= previous_timestamp


def test_add_relationship_supports_hypothesis():
    investigation = create_investigation("Relationship test")

    first = add_entity(investigation, "domain", "example.com")
    second = add_entity(investigation, "domain", "example.net")

    relationship = add_relationship(
        investigation,
        first["entity_id"],
        second["entity_id"],
        "associated_with",
        evidence_type="hypothesis",
        description="Potential relationship requiring verification."
    )

    assert relationship["evidence_type"] == "hypothesis"


def test_add_relationship_allows_reverse_relationship():
    investigation = create_investigation("Relationship test")

    domain = add_entity(investigation, "domain", "example.com")
    ip = add_entity(investigation, "ip", "93.184.216.34")

    add_relationship(
        investigation,
        domain["entity_id"],
        ip["entity_id"],
        "resolves_to"
    )

    reverse = add_relationship(
        investigation,
        ip["entity_id"],
        domain["entity_id"],
        "resolves_to"
    )

    assert reverse["source_entity_id"] == ip["entity_id"]
    assert reverse["target_entity_id"] == domain["entity_id"]
    assert len(investigation["relationships"]) == 2


def test_remove_entity_removes_connected_relationships():
    investigation = create_investigation("Relationship test")

    domain = add_entity(investigation, "domain", "example.com")
    ip = add_entity(investigation, "ip", "93.184.216.34")
    another_domain = add_entity(investigation, "domain", "example.net")

    add_relationship(
        investigation,
        domain["entity_id"],
        ip["entity_id"],
        "resolves_to"
    )

    add_relationship(
        investigation,
        another_domain["entity_id"],
        ip["entity_id"],
        "associated_with"
    )

    result = remove_entity(
        investigation,
        ip["entity_id"]
    )

    assert result is True
    assert len(investigation["entities"]) == 2
    assert len(investigation["relationships"]) == 0


def test_remove_entity_preserves_unrelated_relationships():
    investigation = create_investigation("Relationship test")

    first = add_entity(investigation, "domain", "example.com")
    second = add_entity(investigation, "ip", "93.184.216.34")
    third = add_entity(investigation, "domain", "example.net")
    fourth = add_entity(investigation, "ip", "1.1.1.1")

    add_relationship(
        investigation,
        first["entity_id"],
        second["entity_id"],
        "resolves_to"
    )

    add_relationship(
        investigation,
        third["entity_id"],
        fourth["entity_id"],
        "resolves_to"
    )

    remove_entity(
        investigation,
        first["entity_id"]
    )

    assert len(investigation["relationships"]) == 1
    assert (
        investigation["relationships"][0]["source_entity_id"]
        == third["entity_id"]
    )


def test_remove_nonexistent_entity_does_not_change_relationships():
    investigation = create_investigation("Relationship test")

    first = add_entity(investigation, "domain", "example.com")
    second = add_entity(investigation, "ip", "93.184.216.34")

    add_relationship(
        investigation,
        first["entity_id"],
        second["entity_id"],
        "resolves_to"
    )

    original_relationships = investigation["relationships"].copy()

    result = remove_entity(
        investigation,
        "nonexistent-id"
    )

    assert result is False
    assert investigation["relationships"] == original_relationships

def test_investigation_summary_includes_relationship_count():
    investigation = create_investigation("Summary test")

    domain = add_entity(investigation, "domain", "example.com")
    ip = add_entity(investigation, "ip", "93.184.216.34")

    add_relationship(
        investigation,
        domain["entity_id"],
        ip["entity_id"],
        "resolves_to"
    )

    summary = generate_investigation_summary(investigation)

    assert summary["relationship_count"] == 1
    assert summary["entity_count"] == 2


def test_investigation_summary_without_relationships():
    investigation = create_investigation("Summary test")

    summary = generate_investigation_summary(investigation)

    assert summary["relationship_count"]  == 0