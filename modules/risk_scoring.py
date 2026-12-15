from datetime import datetime, timezone

def calculate_abuse_score(abuse_confidence_score: int | None) -> float | None:
    """
    Converts AbuseIPDB confidence score into TRACE scoring input.

    The original AbuseIPDB score is on a 0-100 scale.
    """

    if abuse_confidence_score is None:
        return None

    if not isinstance(abuse_confidence_score, int):
        raise ValueError("Abuse confidence score must be an integer.")

    if not 0 <= abuse_confidence_score <= 100:
        raise ValueError("Abuse confidence score must be between 0 and 100.")

    return float(abuse_confidence_score)

def calculate_report_score(
    total_reports: int | None,
    distinct_reporters: int | None
) -> float | None:
    """
    Calculates a score based on report volume and reporter diversity.
    Maximum score: 100.
    """

    if total_reports is None or distinct_reporters is None:
        return None

    if not isinstance(total_reports, int) or not isinstance(distinct_reporters, int):
        raise ValueError("Report values must be integers.")

    if total_reports < 0 or distinct_reporters < 0:
        raise ValueError("Report values cannot be negative.")

    if distinct_reporters > total_reports:
        raise ValueError("Distinct reporters cannot exceed total reports.")

    if total_reports == 0:
        return 0.0

    # Report volume: reaches maximum at 100 reports.
    volume_score = min(total_reports / 100, 1.0) * 50

    # Reporter diversity: reaches maximum at 20 distinct reporters.
    diversity_score = min(distinct_reporters / 20, 1.0) * 50

    return round(volume_score + diversity_score, 2)

def calculate_recency_score(last_reported_at: datetime | None) -> float | None:
    """
    Calculates a score based on the age of the latest abuse report.
    """

    if last_reported_at is None:
        return None

    if not isinstance(last_reported_at, datetime):
        raise ValueError("Last reported date must be a datetime object.")

    if last_reported_at.tzinfo is None:
        raise ValueError("Last reported date must include a timezone.")

    now = datetime.now(timezone.utc)
    report_date = last_reported_at.astimezone(timezone.utc)

    age_days = (now - report_date).total_seconds() / 86400

    if age_days < 0:
        raise ValueError("Last reported date cannot be in the future.")

    if age_days <= 7:
        return 100.0
    if age_days <= 30:
        return 75.0
    if age_days <= 90:
        return 50.0
    if age_days <= 180:
        return 25.0

    return 0.0

def calculate_trace_risk_score(
    abuse_score: float | None,
    report_score: float | None,
    recency_score: float | None
) -> float | None:
    """
    Calculates the overall TRACE Risk Score.
    All three components are required.
    """

    scores = {
        "abuse_score": abuse_score,
        "report_score": report_score,
        "recency_score": recency_score
    }

    if any(score is None for score in scores.values()):
        return None

    for name, score in scores.items():
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise ValueError(f"{name} must be a number.")

        if not 0 <= score <= 100:
            raise ValueError(f"{name} must be between 0 and 100.")

    result = (
        abuse_score * 0.60
        + report_score * 0.25
        + recency_score * 0.15
    )

    return round(result, 2)

def classify_trace_risk(score: float | None) -> str:
    """
    Classifies the TRACE Risk Score.
    """

    if score is None:
        return "unknown"

    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("Risk score must be a number.")

    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")

    if score >= 75:
        return "very_high"
    if score >= 50:
        return "high"
    if score >= 20:
        return "elevated"

    return "low"

def generate_risk_assessment(
    abuse_confidence_score: int | None,
    total_reports: int | None,
    distinct_reporters: int | None,
    last_reported_at: datetime | None
) -> dict:

    abuse_score = calculate_abuse_score(abuse_confidence_score)

    report_score = calculate_report_score(
        total_reports,
        distinct_reporters
    )

    recency_score = calculate_recency_score(last_reported_at)

    trace_score = calculate_trace_risk_score(
        abuse_score,
        report_score,
        recency_score
    )

    risk_level = classify_trace_risk(trace_score)

    score_explanation = generate_score_explanation(
        abuse_score=abuse_score,
        report_score=report_score,
        recency_score=recency_score
    )

    return {
        "trace_risk_score": trace_score,
        "risk_level": risk_level,
        "score_explanation": score_explanation,
        "components": {
            "abuse_score": abuse_score,
            "report_score": report_score,
            "recency_score": recency_score
        },
        "weights": {
            "abuse_score": 0.60,
            "report_score": 0.25,
            "recency_score": 0.15
        },
        "assessment_available": trace_score is not None
    }

def generate_score_explanation(
    abuse_score: float | None,
    report_score: float | None,
    recency_score: float | None
) -> list:
    """
    Explains how each component contributes to the TRACE Risk Score.
    """

    explanations = []

    components = {
        "Abuse confidence": (abuse_score, 0.60),
        "Report activity": (report_score, 0.25),
        "Report recency": (recency_score, 0.15)
    }

    for name, (score, weight) in components.items():

        if score is None:
            explanations.append(
                f"{name}: Not available. No contribution calculated."
            )
            continue

        contribution = round(score * weight, 2)

        explanations.append(
            f"{name}: {score}/100, contributing "
            f"{contribution} points ({weight * 100:.0f}% weight)."
        )

    return explanations