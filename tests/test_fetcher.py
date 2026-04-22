from __future__ import annotations

from collections.abc import Iterator
from email.message import Message
from urllib.error import HTTPError, URLError

import pytest

from http_headers_grader import fetcher


class FakeResponse:
    def __init__(self, *, url: str, status: int, headers: list[tuple[str, str]]) -> None:
        self._url = url
        self.status = status
        self._headers = Message()
        for name, value in headers:
            self._headers.add_header(name, value)

    def getcode(self) -> int:
        return self.status

    def geturl(self) -> str:
        return self._url

    def info(self) -> Message:
        return self._headers

    def close(self) -> None:
        return None


def redirect_error(url: str, location: str, status: int = 302) -> HTTPError:
    headers = Message()
    headers.add_header("Location", location)
    return HTTPError(url, status, "redirect", headers, None)


def test_fetch_url_uses_get_timeout_and_user_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_urlopen(request, timeout: float):
        captured["method"] = request.get_method()
        captured["user_agent"] = request.get_header("User-agent")
        captured["timeout"] = timeout
        return FakeResponse(
            url="https://example.com",
            status=200,
            headers=[
                ("Content-Security-Policy", "default-src 'self'"),
                ("Set-Cookie", "a=1; Secure"),
                ("Set-Cookie", "b=2; HttpOnly"),
            ],
        )

    monkeypatch.setattr(fetcher.urllib.request, "urlopen", fake_urlopen)

    result = fetcher.fetch_url("https://example.com", timeout=3.5, user_agent="custom-agent/1.0")

    assert captured == {"method": "GET", "user_agent": "custom-agent/1.0", "timeout": 3.5}
    assert result.url == "https://example.com"
    assert result.final_url == "https://example.com"
    assert result.status_code == 200
    assert result.headers.count(("Set-Cookie", "a=1; Secure")) == 1
    assert result.headers.count(("Set-Cookie", "b=2; HttpOnly")) == 1


def test_fetch_url_follows_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    responses: Iterator[object] = iter(
        [
            redirect_error("https://example.com", "/login", 301),
            FakeResponse(
                url="https://example.com/login",
                status=200,
                headers=[("Strict-Transport-Security", "max-age=31536000")],
            ),
        ]
    )
    seen_urls: list[str] = []

    def fake_urlopen(request, timeout: float):
        seen_urls.append(request.full_url)
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(fetcher.urllib.request, "urlopen", fake_urlopen)

    result = fetcher.fetch_url("https://example.com")

    assert seen_urls == ["https://example.com", "https://example.com/login"]
    assert result.final_url == "https://example.com/login"
    assert result.status_code == 200


def test_fetch_url_no_follow_redirects_returns_redirect_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_count = 0

    def fake_urlopen(request, timeout: float):
        nonlocal call_count
        call_count += 1
        raise redirect_error("https://example.com", "https://example.com/next", 302)

    monkeypatch.setattr(fetcher.urllib.request, "urlopen", fake_urlopen)

    result = fetcher.fetch_url("https://example.com", follow_redirects=False)

    assert call_count == 1
    assert result.final_url == "https://example.com"
    assert result.status_code == 302
    assert ("Location", "https://example.com/next") in result.headers


def test_fetch_url_raises_after_too_many_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    redirect_responses = iter(
        [redirect_error(f"https://example.com/{index}", "/next", 302) for index in range(6)]
    )

    def fake_urlopen(request, timeout: float):
        raise next(redirect_responses)

    monkeypatch.setattr(fetcher.urllib.request, "urlopen", fake_urlopen)

    with pytest.raises(fetcher.FetchError, match="Too many redirects"):
        fetcher.fetch_url("https://example.com")


def test_fetch_url_wraps_url_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(request, timeout: float):
        raise URLError("boom")

    monkeypatch.setattr(fetcher.urllib.request, "urlopen", fake_urlopen)

    with pytest.raises(fetcher.FetchError, match="boom"):
        fetcher.fetch_url("https://example.com")
