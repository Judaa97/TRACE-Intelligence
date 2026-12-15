from datetime import datetime, timezone
from uuid import uuid4

def create_investigation(
        title: str,
        description: str | None = None
) -> dict:
    """
    Creates a new TRACE investigation.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValueError("Investigation title cannot be empty.")

    return {
        "investigation_id": str(uuid4()),
        "title": title,
        "description": description,
        "status": "open",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "entities": [],
        "findings": [],
        "relationships": []
    }

def add_entity(
        investigation: dict,
        entity_type: str,
        entity_value: str
) -> dict:
    """
    Adds an entity to an investigation.
    """

    allowed_entity_types = {
        "ip",
        "domain",
        "email",
        "username"
    }

    if entity_type not in allowed_entity_types:
        raise ValueError("Invalid entity type.")

    if not isinstance(entity_value, str) or not entity_value.strip():
        raise ValueError("Entity value cannot be empty.")

    for existing_entity in investigation["entities"]:
        if (
            existing_entity["entity_type"] == entity_type
            and existing_entity["entity_value"].casefold()
            == entity_value.strip().casefold()
        ):
            raise ValueError(
                "Entity already exists in this investigation."
            )

    entity = {
        "entity_id": str(uuid4()),
        "entity_type": entity_type,
        "entity_value": entity_value,
        "added_at": datetime.now(timezone.utc).isoformat()
    }

    investigation["entities"].append(entity)

    investigation["updated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return entity 


def add_relationship(
        investigation: dict,
        source_entity_id: str,
        target_entity_id: str,
        relationship_type: str,
        description: str | None = None,
        evidence_type: str = "direct_observation",
        source: str | None = None
) -> dict:
    """
    Adds a relationship between two entities in an investigation.
    """

    allowed_relationship_types = {
        "resolves_to",
        "hosts",
        "uses",
        "associated_with",
        "communicates_with",
        "belongs_to",
        "shares_infrastructure_with"
    }

    allowed_evidence_types = {
        "direct_observation",
        "derived",
        "hypothesis"
    }

    if relationship_type not in allowed_relationship_types:
        raise ValueError("Invalid relationship type.")

    if evidence_type not in allowed_evidence_types:
        raise ValueError("Invalid evidence type.")

    if source_entity_id == target_entity_id:
        raise ValueError("An entity cannot have a relationship with itself.")

    entities = investigation["entities"]

    source_entity = next(
        (
            entity for entity in entities
            if entity["entity_id"] == source_entity_id
        ),
        None
    )

    target_entity = next(
        (
            entity for entity in entities
            if entity["entity_id"] == target_entity_id
        ),
        None
    )

    if source_entity is None or target_entity is None:
        raise ValueError("Both entities must exist in the investigation.")

    for existing in investigation["relationships"]:
        if (
            existing["source_entity_id"] == source_entity_id
            and existing["target_entity_id"] == target_entity_id
            and existing["relationship_type"] == relationship_type
        ):
            raise ValueError("Relationship already exists.")

    relationship = {
        "relationship_id": str(uuid4()),
        "source_entity_id": source_entity_id,
        "target_entity_id": target_entity_id,
        "relationship_type": relationship_type,
        "description": description,
        "evidence_type": evidence_type,
        "source": source,
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    investigation["relationships"].append(relationship)

    investigation["updated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return relationship


def remove_entity(
        investigation: dict,
        entity_id: str
) -> bool:
    """
    Removes an entity from an investigation.
    """

    original_count = len(investigation["entities"])

    investigation["entities"] = [
        entity
        for entity in investigation["entities"]
        if entity["entity_id"] != entity_id
    ]

    if len(investigation["entities"]) == original_count:
        return False

    investigation["relationships"] = [
        relationship
        for relationship in investigation.get("relationships", [])
        if (
            relationship["source_entity_id"] != entity_id
            and relationship["target_entity_id"] != entity_id

        )
    ]

    investigation["updated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return True


def add_finding(
        investigation: dict,
        finding: dict
) -> dict:
    """
    Adds an existing Finding to an investigation.
    """

    if not isinstance(finding, dict):
        raise ValueError("Finding must be a dictionary.")
    
    finding_id = finding.get("finding_id")

    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("Finding must have a valid finding_id.")

    required_fields = {
        "finding_id",
        "entity_type",
        "entity_value",
        "finding_type",
        "title",
        "description",
        "source",
        "evidence_type"
    }

    missing_fields = required_fields - finding.keys()

    if missing_fields:
        raise ValueError(
            f"Finding is missing required fields: {sorted(missing_fields)}"
        )

    for existing_finding in investigation["findings"]:
        if existing_finding.get("finding_id") == finding_id:
            raise ValueError(
                "Finding already exists in this investigation."
            )
        
    investigation["findings"].append(finding)

    investigation["updated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return finding


def remove_finding(
        investigation: dict,
        finding_id: str
) -> bool:
    """
    Removes a Finding from an investigation.
    """

    original_count = len(investigation["findings"])

    investigation["findings"] = [
        finding
        for finding in investigation["findings"]
        if finding.get("finding_id") != finding_id
    ]

    if len(investigation["findings"]) == original_count:
        return False

    investigation["updated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return True

def updated_investigation_status(
        investigation: dict,
        new_status: str
) -> dict:
    """
    Updates the status of an investigation.
    """

    allowed_statuses = {
        "open",
        "in_progress",
        "completed",
        "archived"
    }

    if new_status not in allowed_statuses:
        raise ValueError("Invalid investigation status.")

    investigation["status"] = new_status

    investigation["updated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return investigation

def generate_investigation_summary(
        investigation: dict
) -> dict:
    """
    Generates a summary of an investigation.
    """

    severity_counts = {
        "informational": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
        "unknown": 0
    }

    for finding in investigation["findings"]:
        severity = finding.get("severity", "unknown")

        if severity not in severity_counts:
            severity = "unknown"

        severity_counts[severity] += 1

    return{
        "investigation_id": investigation["investigation_id"],
        "title": investigation["title"],
        "status": investigation["status"],
        "entity_count": len(investigation["entities"]),
        "finding_count": len(investigation["findings"]),
        "relationship_count": len(investigation.get("relationships", [])),
        "severity_counts": severity_counts,
        "created_at": investigation["created_at"],
        "updated_at": investigation["updated_at"]
    }