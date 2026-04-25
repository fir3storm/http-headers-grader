# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from email.message import Message

from http_headers_grader import __version__

DEFAULT_USER_AGENT = f"http-headers-grader/{__version__}"
MAX_REDIRECTS = 5
SUPPORTED_SCHEMES = {"http", "https"}


class FetchError(RuntimeError):
    """Raised when a URL cannot be fetched or resolved."""


@dataclass(frozen=True, slots=True)
class FetchResult:
    url: str
    final_url: str
    status_code: int
    headers: list[tuple[str, str]]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def fetch_url(
    url: str,
    *,
    timeout: float = 10.0,
    follow_redirects: bool = True,
    user_agent: str = DEFAULT_USER_AGENT,
    max_redirects: int = MAX_REDIRECTS,
) -> FetchResult:
    _validate_url(url)
    current_url = url
    opener = urllib.request.build_opener(_NoRedirectHandler)

    for hop in range(max_redirects + 1):
        try:
            request = urllib.request.Request(
                current_url,
                headers={"User-Agent": user_agent},
                method="GET",
            )
        except ValueError as exc:
            raise FetchError(str(exc)) from exc

        response = _open_request(opener, request, timeout=timeout)
        status_code = _status_code(response)
        headers = _extract_headers(response.info())

        location = response.info().get("Location")
        if follow_redirects and 300 <= status_code < 400 and location:
            if hop >= max_redirects:
                response.close()
                raise FetchError(f"Too many redirects while fetching {url!r}.")
            next_url = urllib.parse.urljoin(current_url, location)
            response.close()
            _validate_url(next_url)
            current_url = next_url
            continue

        final_url = response.geturl() or current_url
        response.close()
        return FetchResult(
            url=url,
            final_url=final_url,
            status_code=status_code,
            headers=headers,
        )

    raise FetchError(f"Too many redirects while fetching {url!r}.")


def _validate_url(url: str) -> None:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        raise FetchError(str(exc)) from exc

    if not parsed.scheme:
        raise FetchError("URL must include an http:// or https:// scheme.")
    if parsed.scheme.lower() not in SUPPORTED_SCHEMES:
        raise FetchError(f"Unsupported URL scheme {parsed.scheme!r}; use http:// or https://.")
    if not parsed.netloc:
        raise FetchError("URL must include a host.")


def _open_request(opener, request: urllib.request.Request, *, timeout: float):
    try:
        return opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return exc
    except urllib.error.URLError as exc:
        raise FetchError(str(exc.reason)) from exc
    except ValueError as exc:
        raise FetchError(str(exc)) from exc


def _status_code(response) -> int:
    if hasattr(response, "status"):
        return int(response.status)
    return int(response.getcode())


def _extract_headers(message: Message) -> list[tuple[str, str]]:
    if hasattr(message, "raw_items"):
        return list(message.raw_items())
    return list(message.items())
