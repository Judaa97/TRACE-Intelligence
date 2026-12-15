def classify_severity(score: int | float | None) -> str:
    """
    Classifies finding severity based on a numerical score.
    """

    if score is None:
        return "informational"

    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("Severity score must be a number.")

    if not 0 <= score <= 100:
        raise ValueError("Severity score must be between 0 and 100.")

    if score >= 90:
        return "critical"

    if score >= 75:
        return "high"

    if score >= 50:
        return "medium"

    if score > 0:
        return "low"

    return "informational"