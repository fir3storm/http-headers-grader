from __future__ import annotations

import json

from http_headers_grader.report import UrlReport, format_json, format_text
from http_headers_grader.rubric import HeaderGrade


def make_report() -> UrlReport:
    return UrlReport(
        url="https://example.com",
        final_url="https://example.com/login",
        status_code=200,
        grade="A",
        score=95,
        details=[
            HeaderGrade("Strict-Transport-Security", "PRESENT", 20, 20, "Valid HSTS policy.", 5),
            HeaderGrade("Content-Security-Policy", "PRESENT", 20, 25, "unsafe-eval detected."),
            HeaderGrade("Set-Cookie Flags", "PRESENT", 3.33, 5, "Cookie flags present for 2/3."),
        ],
    )


def test_format_text_includes_summary_and_per_header_lines() -> None:
    output = format_text([make_report()])

    assert "URL: https://example.com" in output
    assert "Final URL: https://example.com/login" in output
    assert "Status: 200" in output
    assert "Grade: A" in output
    assert "Score: 95" in output
    assert "Strict-Transport-Security: PRESENT 20/20 (+5 bonus)" in output
    assert "Set-Cookie Flags: PRESENT 3.33/5" in output


def test_format_json_emits_required_fields() -> None:
    payload = json.loads(format_json([make_report()]))

    assert payload == [
        {
            "url": "https://example.com",
            "final_url": "https://example.com/login",
            "status_code": 200,
            "grade": "A",
            "score": 95,
            "details": [
                {
                    "name": "Strict-Transport-Security",
                    "status": "PRESENT",
                    "points": 20,
                    "max_points": 20,
                    "note": "Valid HSTS policy.",
                    "bonus_points": 5,
                },
                {
                    "name": "Content-Security-Policy",
                    "status": "PRESENT",
                    "points": 20,
                    "max_points": 25,
                    "note": "unsafe-eval detected.",
                    "bonus_points": 0,
                },
                {
                    "name": "Set-Cookie Flags",
                    "status": "PRESENT",
                    "points": 3.33,
                    "max_points": 5,
                    "note": "Cookie flags present for 2/3.",
                    "bonus_points": 0,
                },
            ],
        }
    ]
