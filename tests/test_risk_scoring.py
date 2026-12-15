import pytest

from datetime import datetime, timedelta, timezone
from modules.risk_scoring import calculate_abuse_score
from modules.risk_scoring import calculate_report_score
from modules.risk_scoring import calculate_recency_score
from modules.risk_scoring import calculate_trace_risk_score
from modules.risk_scoring import classify_trace_risk
from modules.risk_scoring import generate_risk_assessment

def test_abuse_score_zero():
    assert calculate_abuse_score(0) == 0.0


def test_abuse_score_normal_value():
    assert calculate_abuse_score(45) == 45.0


def test_abuse_score_maximum():
    assert calculate_abuse_score(100) == 100.0


def test_abuse_score_missing():
    assert calculate_abuse_score(None) is None


def test_abuse_score_below_zero():
    with pytest.raises(ValueError):
        calculate_abuse_score(-1)


def test_abuse_score_above_100():
    with pytest.raises(ValueError):
        calculate_abuse_score(101)


def test_abuse_score_invalid_type():
    with pytest.raises(ValueError):
        calculate_abuse_score("50")


def test_report_score_no_reports():
    assert calculate_report_score(0, 0) == 0.0


def test_report_score_normal_values():
    assert calculate_report_score(50, 10) == 50.0


def test_report_score_maximum():
    assert calculate_report_score(100, 20) == 100.0


def test_report_score_missing_data():
    assert calculate_report_score(None, 10) is None
    assert calculate_report_score(10, None) is None


def test_report_score_negative_values():
    with pytest.raises(ValueError):
        calculate_report_score(-1, 0)


def test_report_score_invalid_reporter_count():
    with pytest.raises(ValueError):
        calculate_report_score(10, 11)


def test_report_score_invalid_type():
    with pytest.raises(ValueError):
        calculate_report_score("10", 5)

def test_recency_score_recent_report():
    report_date = datetime.now(timezone.utc) - timedelta(days=3)
    assert calculate_recency_score(report_date) == 100.0


def test_recency_score_30_days():
    report_date = datetime.now(timezone.utc) - timedelta(days=20)
    assert calculate_recency_score(report_date) == 75.0


def test_recency_score_90_days():
    report_date = datetime.now(timezone.utc) - timedelta(days=60)
    assert calculate_recency_score(report_date) == 50.0


def test_recency_score_180_days():
    report_date = datetime.now(timezone.utc) - timedelta(days=120)
    assert calculate_recency_score(report_date) == 25.0


def test_recency_score_old_report():
    report_date = datetime.now(timezone.utc) - timedelta(days=200)
    assert calculate_recency_score(report_date) == 0.0


def test_recency_score_missing_date():
    assert calculate_recency_score(None) is None


def test_recency_score_rejects_timezone_naive_date():
    report_date = datetime.now()
    with pytest.raises(ValueError):
        calculate_recency_score(report_date)


def test_recency_score_rejects_future_date():
    report_date = datetime.now(timezone.utc) + timedelta(days=1)
    with pytest.raises(ValueError):
        calculate_recency_score(report_date)

def test_trace_risk_score_normal_values():
    result = calculate_trace_risk_score(80, 60, 100)
    assert result == 78.0


def test_trace_risk_score_all_zero():
    result = calculate_trace_risk_score(0, 0, 0)
    assert result == 0.0


def test_trace_risk_score_all_maximum():
    result = calculate_trace_risk_score(100, 100, 100)
    assert result == 100.0


def test_trace_risk_score_missing_component():
    result = calculate_trace_risk_score(80, None, 100)
    assert result is None


def test_trace_risk_score_invalid_value():
    with pytest.raises(ValueError):
        calculate_trace_risk_score(120, 50, 50)


def test_trace_risk_score_invalid_type():
    with pytest.raises(ValueError):
        calculate_trace_risk_score("80", 50, 50)

def test_risk_classification_low():
    assert classify_trace_risk(10) == "low"


def test_risk_classification_elevated():
    assert classify_trace_risk(35) == "elevated"


def test_risk_classification_high():
    assert classify_trace_risk(60) == "high"


def test_risk_classification_very_high():
    assert classify_trace_risk(90) == "very_high"


def test_risk_classification_unknown():
    assert classify_trace_risk(None) == "unknown"


def test_risk_classification_boundary_values():
    assert classify_trace_risk(20) == "elevated"
    assert classify_trace_risk(50) == "high"
    assert classify_trace_risk(75) == "very_high"


def test_risk_classification_invalid_value():
    with pytest.raises(ValueError):
        classify_trace_risk(120)


def test_risk_classification_invalid_type():
    with pytest.raises(ValueError):
        classify_trace_risk("high")

def test_generate_complete_risk_assessment():
    result = generate_risk_assessment(
        abuse_confidence_score=80,
        total_reports=50,
        distinct_reporters=10,
        last_reported_at=datetime.now(timezone.utc)
    )

    assert result["trace_risk_score"] == 75.5
    assert result["risk_level"] == "very_high"
    assert result["assessment_available"] is True

    assert result["components"]["abuse_score"] == 80.0
    assert result["components"]["report_score"] == 50.0
    assert result["components"]["recency_score"] == 100.0

    assert result["weights"]["abuse_score"] == 0.60
    assert result["weights"]["report_score"] == 0.25
    assert result["weights"]["recency_score"] == 0.15


def test_generate_incomplete_risk_assessment():
    result = generate_risk_assessment(
        abuse_confidence_score=None,
        total_reports=50,
        distinct_reporters=10,
        last_reported_at=datetime.now(timezone.utc)
    )

    assert result["trace_risk_score"] is None
    assert result["risk_level"] == "unknown"
    assert result["assessment_available"] is False