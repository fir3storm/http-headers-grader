from __future__ import annotations

import json

import pytest

from http_headers_grader import cli, fetcher

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; preload"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "geolocation=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Resource-Policy", "same-site"),
    ("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax"),
]


def test_main_returns_zero_for_all_passing_urls(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch(url: str, **kwargs) -> fetcher.FetchResult:
        return fetcher.FetchResult(url=url, final_url=url, status_code=200, headers=GOOD_HEADERS)

    monkeypatch.setattr(cli.fetcher, "fetch_url", fake_fetch)

    exit_code = cli.main(["https://a.example", "https://b.example"])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "URL: https://a.example" in output
    assert "URL: https://b.example" in output
    assert "Grade: A+" in output


def test_main_returns_one_and_json_when_any_url_is_below_b(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch(url: str, **kwargs) -> fetcher.FetchResult:
        headers = GOOD_HEADERS if "good" in url else []
        return fetcher.FetchResult(url=url, final_url=url, status_code=200, headers=headers)

    monkeypatch.setattr(cli.fetcher, "fetch_url", fake_fetch)

    exit_code = cli.main(["--format", "json", "https://good.example", "https://bad.example"])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload[0]["grade"] == "A+"
    assert payload[1]["grade"] == "F"


def test_main_caps_http_urls_at_grade_d(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch(url: str, **kwargs) -> fetcher.FetchResult:
        return fetcher.FetchResult(url=url, final_url=url, status_code=200, headers=GOOD_HEADERS)

    monkeypatch.setattr(cli.fetcher, "fetch_url", fake_fetch)

    exit_code = cli.main(["http://example.com"])

    output = capsys.readouterr().out
    assert exit_code == 1
    assert "Grade: D" in output


def test_main_passes_timeout_redirect_and_user_agent_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_fetch(url: str, **kwargs) -> fetcher.FetchResult:
        captured["url"] = url
        captured.update(kwargs)
        return fetcher.FetchResult(url=url, final_url=url, status_code=200, headers=GOOD_HEADERS)

    monkeypatch.setattr(cli.fetcher, "fetch_url", fake_fetch)

    exit_code = cli.main(
        [
            "--timeout",
            "3.5",
            "--no-follow-redirects",
            "--user-agent",
            "custom-agent/1.0",
            "https://example.com",
        ]
    )

    assert exit_code == 0
    assert captured == {
        "url": "https://example.com",
        "timeout": 3.5,
        "follow_redirects": False,
        "user_agent": "custom-agent/1.0",
    }


def test_main_returns_two_on_fatal_fetch_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch(url: str, **kwargs) -> fetcher.FetchResult:
        raise fetcher.FetchError("network down")

    monkeypatch.setattr(cli.fetcher, "fetch_url", fake_fetch)

    exit_code = cli.main(["https://example.com"])

    stderr = capsys.readouterr().err
    assert exit_code == 2
    assert "network down" in stderr


def test_main_returns_two_for_scheme_less_urls(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["example.com"])

    stderr = capsys.readouterr().err
    assert exit_code == 2
    assert "example.com" in stderr
    assert "http:// or https://" in stderr


def test_main_version_flag_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])

    assert excinfo.value.code == 0
    assert "0.1.0" in capsys.readouterr().out
