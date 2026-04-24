from __future__ import annotations

import math

import pytest

from http_headers_grader import rubric


def detail_map(headers: list[tuple[str, str]]) -> dict[str, rubric.HeaderGrade]:
    return {detail.name: detail for detail in rubric.grade_headers(headers)}


def test_grade_headers_reports_all_missing_headers() -> None:
    details = rubric.grade_headers([])

    assert [detail.name for detail in details] == [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "Frame Protection",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Resource-Policy",
        "Set-Cookie Flags",
    ]
    assert all(detail.status == "MISSING" for detail in details)
    assert all(detail.points == 0 for detail in details)
    assert all(detail.bonus_points == 0 for detail in details)


def test_header_matching_is_case_insensitive() -> None:
    details = detail_map(
        [
            ("strict-transport-security", "max-age=31536000; preload"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
        ]
    )

    assert details["Strict-Transport-Security"].points == 20
    assert details["Strict-Transport-Security"].bonus_points == 5
    assert details["X-Content-Type-Options"].points == 5
    assert details["Referrer-Policy"].points == 10


def test_hsts_grants_bonus_for_preload_with_large_max_age() -> None:
    detail = detail_map(
        [("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")]
    )["Strict-Transport-Security"]

    assert detail.status == "PRESENT"
    assert detail.points == 20
    assert detail.bonus_points == 5
    assert "preload" in detail.note


def test_hsts_empty_value_scores_zero() -> None:
    detail = detail_map([("Strict-Transport-Security", "   ")])["Strict-Transport-Security"]

    assert detail.status == "PRESENT"
    assert detail.points == 0
    assert "empty" in detail.note


def test_hsts_malformed_max_age_scores_zero() -> None:
    detail = detail_map([("Strict-Transport-Security", "max-age=abc; includeSubDomains")])[
        "Strict-Transport-Security"
    ]

    assert detail.status == "PRESENT"
    assert detail.points == 0
    assert "invalid max-age" in detail.note


@pytest.mark.parametrize("max_age", ["0", "-1"])
def test_hsts_non_positive_max_age_scores_zero_without_bonus(max_age: str) -> None:
    detail = detail_map([("Strict-Transport-Security", f"max-age={max_age}; preload")])[
        "Strict-Transport-Security"
    ]

    assert detail.status == "PRESENT"
    assert detail.points == 0
    assert detail.bonus_points == 0
    assert "non-positive max-age" in detail.note


def test_csp_full_points_without_unsafe_directives() -> None:
    detail = detail_map(
        [("Content-Security-Policy", "default-src 'self'; script-src 'self' cdn.example")]
    )["Content-Security-Policy"]

    assert detail.status == "PRESENT"
    assert detail.points == 25
    assert detail.bonus_points == 0


@pytest.mark.parametrize(
    ("policy", "expected_points"),
    [
        ("script-src 'self' 'unsafe-inline'", 15),
        ("default-src 'self' 'unsafe-inline'", 15),
        ("script-src 'self' 'unsafe-eval'", 20),
        ("default-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-eval'", 10),
    ],
)
def test_csp_deductions_apply_for_unsafe_directives(policy: str, expected_points: int) -> None:
    detail = detail_map([("Content-Security-Policy", policy)])["Content-Security-Policy"]

    assert detail.points == expected_points


@pytest.mark.parametrize(
    "policy",
    [
        "default-src *; script-src 'self'",
        "default-src 'self'; script-src *",
    ],
)
def test_csp_deducts_for_wildcard_default_or_script_sources(policy: str) -> None:
    detail = detail_map([("Content-Security-Policy", policy)])["Content-Security-Policy"]

    assert detail.points == 15
    assert "Wildcard source" in detail.note


def test_csp_malformed_directives_score_zero() -> None:
    detail = detail_map([("Content-Security-Policy", "'self' https:")])["Content-Security-Policy"]

    assert detail.status == "PRESENT"
    assert detail.points == 0
    assert "parse" in detail.note


@pytest.mark.parametrize("value", ["DENY", "SAMEORIGIN"])
def test_frame_protection_accepts_x_frame_options(value: str) -> None:
    detail = detail_map([("X-Frame-Options", value)])["Frame Protection"]
    assert detail.points == 10


@pytest.mark.parametrize("value", ["ALLOW-FROM https://example.com", "", "ALLOWALL"])
def test_frame_protection_rejects_unusable_x_frame_options(value: str) -> None:
    detail = detail_map([("X-Frame-Options", value)])["Frame Protection"]

    assert detail.status == "PRESENT"
    assert detail.points == 0


def test_frame_protection_accepts_csp_frame_ancestors() -> None:
    detail = detail_map([("Content-Security-Policy", "frame-ancestors 'none'")])["Frame Protection"]
    assert detail.points == 10


@pytest.mark.parametrize(
    ("value", "expected"),
    [("nosniff", 5), ("NoSnIfF", 5), ("", 0), ("sniff", 0)],
)
def test_x_content_type_options_requires_nosniff(value: str, expected: int) -> None:
    detail = detail_map([("X-Content-Type-Options", value)])["X-Content-Type-Options"]
    assert detail.points == expected


@pytest.mark.parametrize(
    "policy",
    [
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    ],
)
def test_referrer_policy_full_tier_values(policy: str) -> None:
    detail = detail_map([("Referrer-Policy", policy)])["Referrer-Policy"]
    assert detail.points == 10


@pytest.mark.parametrize("policy", ["origin", "origin-when-cross-origin"])
def test_referrer_policy_half_tier_values(policy: str) -> None:
    detail = detail_map([("Referrer-Policy", policy)])["Referrer-Policy"]
    assert detail.points == 5


@pytest.mark.parametrize("policy", ["unsafe-url", "custom-policy", ""])
def test_referrer_policy_zero_tier_values(policy: str) -> None:
    detail = detail_map([("Referrer-Policy", policy)])["Referrer-Policy"]
    assert detail.points == 0


@pytest.mark.parametrize(
    "value",
    [
        "geolocation=()",
        "camera=(self)",
        "microphone=('self')",
    ],
)
def test_permissions_policy_restricted_features_score_full(value: str) -> None:
    detail = detail_map([("Permissions-Policy", value)])["Permissions-Policy"]
    assert detail.points == 10


def test_permissions_policy_present_but_unrelated_scores_partial() -> None:
    detail = detail_map([("Permissions-Policy", "fullscreen=(self)")])["Permissions-Policy"]
    assert detail.points == 5


def test_permissions_policy_empty_value_scores_zero() -> None:
    detail = detail_map([("Permissions-Policy", "   ")])["Permissions-Policy"]
    assert detail.points == 0


def test_permissions_policy_malformed_directive_scores_partial() -> None:
    detail = detail_map([("Permissions-Policy", "geolocation")])["Permissions-Policy"]
    assert detail.points == 5
    assert "parse" in detail.note


def test_cross_origin_headers_score_when_present() -> None:
    details = detail_map(
        [
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Embedder-Policy", "require-corp"),
            ("Cross-Origin-Resource-Policy", "same-site"),
        ]
    )

    assert details["Cross-Origin-Opener-Policy"].points == 5
    assert details["Cross-Origin-Embedder-Policy"].points == 5
    assert details["Cross-Origin-Resource-Policy"].points == 5


def test_cross_origin_headers_accept_known_protective_values() -> None:
    details = detail_map(
        [
            ("Cross-Origin-Opener-Policy", "same-origin-allow-popups"),
            ("Cross-Origin-Embedder-Policy", "credentialless"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ]
    )

    assert details["Cross-Origin-Opener-Policy"].points == 5
    assert details["Cross-Origin-Embedder-Policy"].points == 5
    assert details["Cross-Origin-Resource-Policy"].points == 5


def test_cross_origin_headers_reject_non_protective_values() -> None:
    details = detail_map(
        [
            ("Cross-Origin-Opener-Policy", "unsafe-none"),
            ("Cross-Origin-Embedder-Policy", "unsafe-none"),
            ("Cross-Origin-Resource-Policy", "cross-origin"),
        ]
    )

    assert details["Cross-Origin-Opener-Policy"].points == 0
    assert details["Cross-Origin-Embedder-Policy"].points == 0
    assert details["Cross-Origin-Resource-Policy"].points == 0


def test_cookie_flags_missing_when_no_cookies_are_set() -> None:
    detail = detail_map([])["Set-Cookie Flags"]
    assert detail.status == "MISSING"
    assert detail.points == 0


def test_cookie_flags_score_proportionally_for_single_cookie() -> None:
    detail = detail_map([("Set-Cookie", "session=abc; Secure; HttpOnly")])["Set-Cookie Flags"]
    assert math.isclose(detail.points, 3.33, rel_tol=0, abs_tol=0.01)


def test_cookie_flags_score_proportionally_across_multiple_cookies() -> None:
    detail = detail_map(
        [
            ("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Lax"),
            ("Set-Cookie", "b=2; Secure"),
        ]
    )["Set-Cookie Flags"]

    assert math.isclose(detail.points, 3.33, rel_tol=0, abs_tol=0.01)
    assert "4/6" in detail.note


def test_cookie_flag_matching_is_case_insensitive() -> None:
    detail = detail_map([("set-cookie", "theme=dark; secure; httponly; samesite=Strict")])[
        "Set-Cookie Flags"
    ]

    assert detail.points == 5


def test_cookie_flag_matching_requires_standalone_attributes() -> None:
    detail = detail_map(
        [("Set-Cookie", "session=securevaluehttponly; Secure=true; HttpOnly=true; SameSite")]
    )["Set-Cookie Flags"]

    assert detail.points == 0
    assert "0/3" in detail.note
