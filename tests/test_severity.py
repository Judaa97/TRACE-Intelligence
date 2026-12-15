import pytest

from modules.severity import classify_severity


@pytest.mark.parametrize(
    "score, expected",
    [
        (0, "informational"),
        (1, "low"),
        (25, "low"),
        (49, "low"),
        (50, "medium"),
        (74, "medium"),
        (75, "high"),
        (89, "high"),
        (90, "critical"),
        (100, "critical"),
        (None, "informational"),
    ]
)
def test_classify_severity(score, expected):
    assert classify_severity(score) == expected

def test_classify_severity_rejects_negative_score():
    with pytest.raises(ValueError):
        classify_severity(-1)


def test_classify_severity_rejects_score_above_100():
    with pytest.raises(ValueError):
        classify_severity(101)


def test_classify_severity_rejects_boolean():
    with pytest.raises(ValueError):
        classify_severity(True)