# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

FULL_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
HALF_REFERRER_POLICIES = {"origin", "origin-when-cross-origin"}
PERMISSIONS_FEATURES = {"geolocation", "camera", "microphone"}
CSP_BROAD_SOURCE_DIRECTIVES = ("default-src", "script-src")
PROTECTIVE_COOP_POLICIES = {
    "same-origin",
    "same-origin-allow-popups",
    "noopener-allow-popups",
}
PROTECTIVE_COEP_POLICIES = {"require-corp", "credentialless"}
PROTECTIVE_CORP_POLICIES = {"same-origin", "same-site"}
RECOGNIZED_CORP_POLICIES = PROTECTIVE_CORP_POLICIES | {"cross-origin"}


@dataclass(frozen=True, slots=True)
class HeaderGrade:
    name: str
    status: str
    points: float
    max_points: float
    note: str
    bonus_points: float = 0.0


def normalize_headers(header_items: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    normalized: dict[str, list[str]] = {}
    for name, value in header_items:
        normalized.setdefault(name.strip().lower(), []).append(value.strip())
    return normalized


def grade_headers(header_items: Iterable[tuple[str, str]]) -> list[HeaderGrade]:
    normalized = normalize_headers(header_items)
    csp_parsed = _parse_csp(_first_value(normalized, "content-security-policy"))

    return [
        _grade_hsts(normalized),
        _grade_csp(normalized, csp_parsed),
        _grade_frame_protection(normalized, csp_parsed),
        _grade_x_content_type_options(normalized),
        _grade_referrer_policy(normalized),
        _grade_permissions_policy(normalized),
        _grade_policy_value(
            normalized,
            "cross-origin-opener-policy",
            "Cross-Origin-Opener-Policy",
            PROTECTIVE_COOP_POLICIES,
            PROTECTIVE_COOP_POLICIES | {"unsafe-none"},
        ),
        _grade_policy_value(
            normalized,
            "cross-origin-embedder-policy",
            "Cross-Origin-Embedder-Policy",
            PROTECTIVE_COEP_POLICIES,
            PROTECTIVE_COEP_POLICIES | {"unsafe-none"},
        ),
        _grade_policy_value(
            normalized,
            "cross-origin-resource-policy",
            "Cross-Origin-Resource-Policy",
            PROTECTIVE_CORP_POLICIES,
            RECOGNIZED_CORP_POLICIES,
        ),
        _grade_cookie_flags(normalized),
    ]


def _first_value(headers: dict[str, list[str]], key: str) -> str | None:
    values = headers.get(key)
    if not values:
        return None
    return values[0]


def _grade_hsts(headers: dict[str, list[str]]) -> HeaderGrade:
    value = _first_value(headers, "strict-transport-security")
    if value is None:
        return HeaderGrade("Strict-Transport-Security", "MISSING", 0, 20, "Header is missing.")
    if not value:
        return HeaderGrade("Strict-Transport-Security", "PRESENT", 0, 20, "Header is empty.")

    directives = _parse_directives(value, separator=";")
    max_age = directives.get("max-age")
    if max_age is None:
        return HeaderGrade(
            "Strict-Transport-Security",
            "PRESENT",
            0,
            20,
            "Policy is missing a valid max-age directive.",
        )

    try:
        max_age_value = int(max_age)
    except ValueError:
        return HeaderGrade(
            "Strict-Transport-Security", "PRESENT", 0, 20, "Policy has an invalid max-age value."
        )

    if max_age_value <= 0:
        return HeaderGrade(
            "Strict-Transport-Security",
            "PRESENT",
            0,
            20,
            "Policy has a non-positive max-age value.",
        )

    bonus = 5.0 if "preload" in directives and max_age_value >= 15_768_000 else 0.0
    note = "Valid HSTS policy."
    if bonus:
        note = "Valid HSTS policy with preload-ready max-age."
    return HeaderGrade("Strict-Transport-Security", "PRESENT", 20, 20, note, bonus)


def _grade_csp(headers: dict[str, list[str]], parsed: dict[str, list[str]] | None) -> HeaderGrade:
    value = _first_value(headers, "content-security-policy")
    if value is None:
        return HeaderGrade("Content-Security-Policy", "MISSING", 0, 25, "Header is missing.")
    if not value:
        return HeaderGrade("Content-Security-Policy", "PRESENT", 0, 25, "Header is empty.")
    if not parsed:
        return HeaderGrade(
            "Content-Security-Policy",
            "PRESENT",
            0,
            25,
            "Policy could not be parsed into directives.",
        )

    points = 25.0
    notes: list[str] = []

    default_tokens = {token.lower() for token in parsed.get("default-src", [])}
    script_tokens = {token.lower() for token in parsed.get("script-src", [])}
    policy_tokens = default_tokens | script_tokens

    if "unsafe-inline" in policy_tokens or "'unsafe-inline'" in policy_tokens:
        points -= 10
        notes.append("unsafe-inline detected")
    if "unsafe-eval" in policy_tokens or "'unsafe-eval'" in policy_tokens:
        points -= 5
        notes.append("unsafe-eval detected")
    if any("*" in parsed.get(directive, []) for directive in CSP_BROAD_SOURCE_DIRECTIVES):
        points -= 10
        notes.append("wildcard source detected")

    note = "Policy present without unsafe script directives."
    if notes:
        note = "; ".join(notes).capitalize() + "."
    return HeaderGrade("Content-Security-Policy", "PRESENT", max(points, 0), 25, note)


def _grade_frame_protection(
    headers: dict[str, list[str]], parsed_csp: dict[str, list[str]] | None
) -> HeaderGrade:
    xfo = _first_value(headers, "x-frame-options")
    if xfo and xfo.lower() in {"deny", "sameorigin"}:
        return HeaderGrade(
            "Frame Protection", "PRESENT", 10, 10, f"X-Frame-Options is set to {xfo!r}."
        )

    if parsed_csp and parsed_csp.get("frame-ancestors"):
        return HeaderGrade(
            "Frame Protection", "PRESENT", 10, 10, "CSP frame-ancestors directive is present."
        )

    if xfo is not None or _first_value(headers, "content-security-policy") is not None:
        return HeaderGrade(
            "Frame Protection", "PRESENT", 0, 10, "No usable frame protection found."
        )
    return HeaderGrade("Frame Protection", "MISSING", 0, 10, "Header is missing.")


def _grade_x_content_type_options(headers: dict[str, list[str]]) -> HeaderGrade:
    value = _first_value(headers, "x-content-type-options")
    if value is None:
        return HeaderGrade("X-Content-Type-Options", "MISSING", 0, 5, "Header is missing.")
    if value.lower() == "nosniff":
        return HeaderGrade("X-Content-Type-Options", "PRESENT", 5, 5, "nosniff is enabled.")
    if not value:
        return HeaderGrade("X-Content-Type-Options", "PRESENT", 0, 5, "Header is empty.")
    return HeaderGrade("X-Content-Type-Options", "PRESENT", 0, 5, "Header is not set to nosniff.")


def _grade_referrer_policy(headers: dict[str, list[str]]) -> HeaderGrade:
    value = _first_value(headers, "referrer-policy")
    if value is None:
        return HeaderGrade("Referrer-Policy", "MISSING", 0, 10, "Header is missing.")
    if not value:
        return HeaderGrade("Referrer-Policy", "PRESENT", 0, 10, "Header is empty.")

    policy = value.split(",", 1)[0].strip().lower()
    if policy in FULL_REFERRER_POLICIES:
        return HeaderGrade("Referrer-Policy", "PRESENT", 10, 10, f"Policy {policy!r} is strong.")
    if policy in HALF_REFERRER_POLICIES:
        return HeaderGrade("Referrer-Policy", "PRESENT", 5, 10, f"Policy {policy!r} is partial.")
    if policy == "unsafe-url":
        return HeaderGrade("Referrer-Policy", "PRESENT", 0, 10, "Policy is unsafe-url.")
    return HeaderGrade(
        "Referrer-Policy", "PRESENT", 0, 10, f"Policy {policy!r} is unrecognized or weak."
    )


def _grade_permissions_policy(headers: dict[str, list[str]]) -> HeaderGrade:
    value = _first_value(headers, "permissions-policy")
    if value is None:
        return HeaderGrade("Permissions-Policy", "MISSING", 0, 10, "Header is missing.")
    if not value:
        return HeaderGrade("Permissions-Policy", "PRESENT", 0, 10, "Header is empty.")

    parsed = _parse_permissions_policy(value)
    if any(_is_restrictive_feature(feature, allow_list) for feature, allow_list in parsed.items()):
        return HeaderGrade(
            "Permissions-Policy",
            "PRESENT",
            10,
            10,
            "Policy restricts geolocation, camera, or microphone.",
        )

    if parsed:
        return HeaderGrade(
            "Permissions-Policy",
            "PRESENT",
            5,
            10,
            "Policy is present but does not restrict a tracked feature.",
        )

    return HeaderGrade(
        "Permissions-Policy",
        "PRESENT",
        5,
        10,
        "Policy is present but could not be parsed into known directives.",
    )


def _grade_simple_presence(
    headers: dict[str, list[str]], header_name: str, label: str
) -> HeaderGrade:
    value = _first_value(headers, header_name)
    if value is None:
        return HeaderGrade(label, "MISSING", 0, 5, "Header is missing.")
    if not value:
        return HeaderGrade(label, "PRESENT", 0, 5, "Header is empty.")
    return HeaderGrade(label, "PRESENT", 5, 5, f"Header is set to {value!r}.")


def _grade_policy_value(
    headers: dict[str, list[str]],
    header_name: str,
    label: str,
    protective_values: set[str],
    recognized_values: set[str],
) -> HeaderGrade:
    value = _first_value(headers, header_name)
    if value is None:
        return HeaderGrade(label, "MISSING", 0, 5, "Header is missing.")
    if not value:
        return HeaderGrade(label, "PRESENT", 0, 5, "Header is empty.")

    policy = value.split(";", 1)[0].strip().lower()
    if policy in protective_values:
        return HeaderGrade(label, "PRESENT", 5, 5, f"Policy {policy!r} is protective.")
    if policy in recognized_values:
        return HeaderGrade(label, "PRESENT", 0, 5, f"Policy {policy!r} is not protective.")
    return HeaderGrade(label, "PRESENT", 0, 5, f"Policy {policy!r} is unrecognized.")


def _grade_cookie_flags(headers: dict[str, list[str]]) -> HeaderGrade:
    values = headers.get("set-cookie")
    if not values:
        return HeaderGrade("Set-Cookie Flags", "MISSING", 0, 5, "No Set-Cookie headers found.")

    total_flags = len(values) * 3
    present_flags = 0
    for cookie in values:
        attributes = _parse_set_cookie_attributes(cookie)
        if attributes.get("secure") is None and "secure" in attributes:
            present_flags += 1
        if attributes.get("httponly") is None and "httponly" in attributes:
            present_flags += 1
        samesite = attributes.get("samesite")
        if samesite is not None and samesite:
            present_flags += 1

    points = round((present_flags / total_flags) * 5, 2)
    note = f"Cookie flags present for {present_flags}/{total_flags} expected attributes."
    return HeaderGrade("Set-Cookie Flags", "PRESENT", points, 5, note)


def _parse_set_cookie_attributes(cookie: str) -> dict[str, str | None]:
    attributes: dict[str, str | None] = {}
    parts = cookie.split(";")
    for raw_attribute in parts[1:]:
        attribute = raw_attribute.strip()
        if not attribute:
            continue
        if "=" not in attribute:
            attributes[attribute.lower()] = None
            continue
        key, value = attribute.split("=", 1)
        attributes[key.strip().lower()] = value.strip()
    return attributes


def _parse_csp(value: str | None) -> dict[str, list[str]] | None:
    if value is None:
        return None

    directives: dict[str, list[str]] = {}
    for chunk in value.split(";"):
        parts = [part for part in chunk.strip().split() if part]
        if not parts:
            continue
        name, *tokens = parts
        if "-" not in name:
            continue
        directives[name.lower()] = tokens
    return directives or None


def _parse_directives(value: str, separator: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for chunk in value.split(separator):
        directive = chunk.strip()
        if not directive:
            continue
        if "=" not in directive:
            directives[directive.lower()] = ""
            continue
        key, raw_value = directive.split("=", 1)
        directives[key.strip().lower()] = raw_value.strip().strip('"')
    return directives


def _parse_permissions_policy(value: str) -> dict[str, tuple[str, ...]]:
    directives: dict[str, tuple[str, ...]] = {}
    normalized = value.replace(";", ",")
    for chunk in normalized.split(","):
        directive = chunk.strip()
        if not directive or "=" not in directive:
            continue
        key, raw_allow_list = directive.split("=", 1)
        key = key.strip().lower()
        raw_allow_list = raw_allow_list.strip()
        if not raw_allow_list.startswith("(") or not raw_allow_list.endswith(")"):
            continue
        inner = raw_allow_list[1:-1].strip()
        if not inner:
            directives[key] = ()
            continue
        tokens = tuple(
            token.strip().strip("\"'").lower() for token in inner.split() if token.strip()
        )
        directives[key] = tokens
    return directives


def _is_restrictive_feature(feature: str, allow_list: tuple[str, ...]) -> bool:
    if feature not in PERMISSIONS_FEATURES:
        return False
    return not allow_list or allow_list == ("self",)
