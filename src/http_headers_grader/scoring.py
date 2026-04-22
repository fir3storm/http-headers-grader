# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from http_headers_grader.rubric import HeaderGrade

PASSING_GRADES = {"A+", "A", "B"}
GRADE_ORDER = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4, "A+": 5}


@dataclass(frozen=True, slots=True)
class ScoreSummary:
    base_score: float
    bonus_points: float
    total_score: float
    grade: str
    capped_for_insecure_scheme: bool = False


def summarize_score(
    details: Iterable[HeaderGrade], *, insecure_scheme: bool = False
) -> ScoreSummary:
    detail_list = list(details)
    base_score = round(sum(detail.points for detail in detail_list), 2)
    bonus_points = round(sum(detail.bonus_points for detail in detail_list), 2)
    total_score = round(base_score + bonus_points, 2)

    grade = grade_for_score(total_score)
    capped = False
    if insecure_scheme and GRADE_ORDER[grade] > GRADE_ORDER["D"]:
        grade = "D"
        capped = True

    return ScoreSummary(base_score, bonus_points, total_score, grade, capped)


def grade_for_score(score: float) -> str:
    if score >= 100:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def is_passing_grade(grade: str) -> bool:
    return grade in PASSING_GRADES
