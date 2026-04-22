# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass

from http_headers_grader.rubric import HeaderGrade


@dataclass(frozen=True, slots=True)
class UrlReport:
    url: str
    final_url: str
    status_code: int
    grade: str
    score: float
    details: list[HeaderGrade]


def format_text(reports: Iterable[UrlReport]) -> str:
    sections = [_format_report(report) for report in reports]
    return "\n\n".join(sections)


def format_json(reports: Iterable[UrlReport]) -> str:
    payload = []
    for report in reports:
        payload.append(
            {
                "url": report.url,
                "final_url": report.final_url,
                "status_code": report.status_code,
                "grade": report.grade,
                "score": _normalize_number(report.score),
                "details": [
                    {
                        **asdict(detail),
                        "points": _normalize_number(detail.points),
                        "max_points": _normalize_number(detail.max_points),
                        "bonus_points": _normalize_number(detail.bonus_points),
                    }
                    for detail in report.details
                ],
            }
        )
    return json.dumps(payload, indent=2)


def _format_report(report: UrlReport) -> str:
    lines = [
        f"URL: {report.url}",
        f"Final URL: {report.final_url}",
        f"Status: {report.status_code}",
        f"Grade: {report.grade}",
        f"Score: {_format_number(report.score)}",
        "Details:",
    ]
    lines.extend(_format_detail(detail) for detail in report.details)
    return "\n".join(lines)


def _format_detail(detail: HeaderGrade) -> str:
    score_text = f"{_format_number(detail.points)}/{_format_number(detail.max_points)}"
    if detail.bonus_points:
        score_text += f" (+{_format_number(detail.bonus_points)} bonus)"
    return f"- {detail.name}: {detail.status} {score_text} - {detail.note}"


def _format_number(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _normalize_number(value: float) -> float | int:
    return int(value) if float(value).is_integer() else round(value, 2)
