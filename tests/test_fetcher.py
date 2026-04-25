from __future__ import annotations

from collections.abc import Iterator
from email.message import Message
from urllib.error import HTTPError, URLError

import pytest

from http_headers_grader import fetcher


class FakeOpener:
    def __init__(self, responses: Iterator[object]) -> None:
        self._responses = responses
        self.handlers: tuple[object, ...] = ()
        self.requests: list[object] = []
        self.timeouts: list[float] = []

    def open(self, request, timeout: float):
        self.requests.append(request)
        self.timeouts.append(timeout)
        response = next(self._responses)
        if isinstance(response, Exception):
            raise response
        return response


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


def install_fake_opener(monkeypatch: pytest.MonkeyPatch, responses: list[object]) -> FakeOpener:
    opener = FakeOpener(iter(responses))

    def fake_build_opener(*handlers):
        opener.handlers = handlers
        return opener

    monkeypatch.setattr(fetcher.urllib.request, "build_opener", fake_build_opener)
    return opener


def test_fetch_url_uses_get_timeout_and_user_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    opener = install_fake_opener(
        monkeypatch,
        [
            FakeResponse(
                url="https://example.com",
                status=200,
                headers=[
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("Set-Cookie", "a=1; Secure"),
                    ("Set-Cookie", "b=2; HttpOnly"),
                ],
            )
        ],
    )

    result = fetcher.fetch_url("https://example.com", timeout=3.5, user_agent="custom-agent/1.0")

    request = opener.requests[0]
    assert request.get_method() == "GET"
    assert request.get_header("User-agent") == "custom-agent/1.0"
    assert opener.timeouts == [3.5]
    assert result.url == "https://example.com"
    assert result.final_url == "https://example.com"
    assert result.status_code == 200
    assert result.headers.count(("Set-Cookie", "a=1; Secure")) == 1
    assert result.headers.count(("Set-Cookie", "b=2; HttpOnly")) == 1


def test_fetch_url_uses_local_no_redirect_opener(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_install_opener(_opener) -> None:
        raise AssertionError("fetch_url must not mutate the global urllib opener")

    monkeypatch.setattr(fetcher.urllib.request, "install_opener", fail_install_opener)
    opener = install_fake_opener(
        monkeypatch,
        [
            FakeResponse(
                url="https://example.com",
                status=200,
                headers=[],
            )
        ],
    )

    result = fetcher.fetch_url("https://example.com")

    assert result.status_code == 200
    assert fetcher._NoRedirectHandler in opener.handlers


def test_fetch_url_rejects_scheme_less_urls() -> None:
    with pytest.raises(fetcher.FetchError, match="http:// or https://"):
        fetcher.fetch_url("example.com")


def test_fetch_url_rejects_unsupported_schemes() -> None:
    with pytest.raises(fetcher.FetchError, match="Unsupported URL scheme 'ftp'"):
        fetcher.fetch_url("ftp://example.com")


def test_fetch_url_rejects_urls_without_hosts() -> None:
    with pytest.raises(fetcher.FetchError, match="host"):
        fetcher.fetch_url("https:///missing-host")


def test_fetch_url_wraps_opener_value_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    opener = install_fake_opener(
        monkeypatch,
        [
            ValueError("unknown url type: https"),
        ],
    )

    with pytest.raises(fetcher.FetchError, match="unknown url type"):
        fetcher.fetch_url("https://example.com")

    assert len(opener.requests) == 1


def test_fetch_url_wraps_request_value_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_opener(
        monkeypatch,
        [
            FakeResponse(
                url="https://example.com",
                status=200,
                headers=[],
            )
        ],
    )

    def fail_request(*_args, **_kwargs):
        raise ValueError("invalid request")

    monkeypatch.setattr(fetcher.urllib.request, "Request", fail_request)

    with pytest.raises(fetcher.FetchError, match="invalid request"):
        fetcher.fetch_url("https://example.com")


def test_fetch_url_follows_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    opener = install_fake_opener(
        monkeypatch,
        [
            redirect_error("https://example.com", "/login", 301),
            FakeResponse(
                url="https://example.com/login",
                status=200,
                headers=[("Strict-Transport-Security", "max-age=31536000")],
            ),
        ],
    )

    result = fetcher.fetch_url("https://example.com")

    assert [request.full_url for request in opener.requests] == [
        "https://example.com",
        "https://example.com/login",
    ]
    assert result.final_url == "https://example.com/login"
    assert result.status_code == 200


def test_fetch_url_no_follow_redirects_returns_redirect_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opener = install_fake_opener(
        monkeypatch,
        [
            redirect_error("https://example.com", "https://example.com/next", 302),
        ],
    )

    result = fetcher.fetch_url("https://example.com", follow_redirects=False)

    assert len(opener.requests) == 1
    assert result.final_url == "https://example.com"
    assert result.status_code == 302
    assert ("Location", "https://example.com/next") in result.headers


def test_fetch_url_raises_after_too_many_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    opener = install_fake_opener(
        monkeypatch,
        [redirect_error(f"https://example.com/{index}", "/next", 302) for index in range(6)],
    )

    with pytest.raises(fetcher.FetchError, match="Too many redirects"):
        fetcher.fetch_url("https://example.com")

    assert len(opener.requests) == 6


def test_fetch_url_wraps_url_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    opener = install_fake_opener(monkeypatch, [URLError("boom")])

    with pytest.raises(fetcher.FetchError, match="boom"):
        fetcher.fetch_url("https://example.com")

    assert len(opener.requests) == 1
