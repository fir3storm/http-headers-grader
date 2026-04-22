from __future__ import annotations

from http_headers_grader import scoring
from http_headers_grader.rubric import HeaderGrade


def test_summarize_score_adds_base_and_bonus_points() -> None:
    summary = scoring.summarize_score(
        [
            HeaderGrade("Strict-Transport-Security", "PRESENT", 20, 20, "ok", 5),
            HeaderGrade("Content-Security-Policy", "PRESENT", 25, 25, "ok"),
            HeaderGrade("Frame Protection", "PRESENT", 10, 10, "ok"),
            HeaderGrade("X-Content-Type-Options", "PRESENT", 5, 5, "ok"),
            HeaderGrade("Referrer-Policy", "PRESENT", 10, 10, "ok"),
            HeaderGrade("Permissions-Policy", "PRESENT", 10, 10, "ok"),
            HeaderGrade("Cross-Origin-Opener-Policy", "PRESENT", 5, 5, "ok"),
            HeaderGrade("Cross-Origin-Embedder-Policy", "PRESENT", 5, 5, "ok"),
            HeaderGrade("Cross-Origin-Resource-Policy", "PRESENT", 5, 5, "ok"),
            HeaderGrade("Set-Cookie Flags", "PRESENT", 5, 5, "ok"),
        ]
    )

    assert summary.base_score == 100
    assert summary.bonus_points == 5
    assert summary.total_score == 105
    assert summary.grade == "A+"


def test_grade_for_score_uses_expected_bands() -> None:
    assert scoring.grade_for_score(100) == "A+"
    assert scoring.grade_for_score(99) == "A"
    assert scoring.grade_for_score(89) == "B"
    assert scoring.grade_for_score(79) == "C"
    assert scoring.grade_for_score(69) == "D"
    assert scoring.grade_for_score(59) == "F"


def test_insecure_http_scheme_caps_grade_at_d() -> None:
    summary = scoring.summarize_score(
        [HeaderGrade("Content-Security-Policy", "PRESENT", 95, 100, "ok")],
        insecure_scheme=True,
    )

    assert summary.total_score == 95
    assert summary.grade == "D"
    assert summary.capped_for_insecure_scheme is True


def test_insecure_http_scheme_does_not_raise_low_scores() -> None:
    summary = scoring.summarize_score(
        [HeaderGrade("Content-Security-Policy", "PRESENT", 50, 100, "ok")],
        insecure_scheme=True,
    )

    assert summary.grade == "F"


def test_is_passing_grade_requires_b_or_better() -> None:
    assert scoring.is_passing_grade("A+")
    assert scoring.is_passing_grade("A")
    assert scoring.is_passing_grade("B")
    assert not scoring.is_passing_grade("C")
    assert not scoring.is_passing_grade("F")
