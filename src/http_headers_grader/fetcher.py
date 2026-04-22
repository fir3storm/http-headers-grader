# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from email.message import Message

from http_headers_grader import __version__

DEFAULT_USER_AGENT = f"http-headers-grader/{__version__}"
MAX_REDIRECTS = 5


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
    current_url = url

    with _no_redirects_installed():
        for hop in range(max_redirects + 1):
            request = urllib.request.Request(
                current_url,
                headers={"User-Agent": user_agent},
                method="GET",
            )
            response = _open_request(request, timeout=timeout)
            status_code = _status_code(response)
            headers = _extract_headers(response.info())

            location = response.info().get("Location")
            if follow_redirects and 300 <= status_code < 400 and location:
                if hop >= max_redirects:
                    raise FetchError(f"Too many redirects while fetching {url!r}.")
                current_url = urllib.parse.urljoin(current_url, location)
                response.close()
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


def _open_request(request: urllib.request.Request, *, timeout: float):
    try:
        return urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return exc
    except urllib.error.URLError as exc:
        raise FetchError(str(exc.reason)) from exc


def _status_code(response) -> int:
    if hasattr(response, "status"):
        return int(response.status)
    return int(response.getcode())


def _extract_headers(message: Message) -> list[tuple[str, str]]:
    if hasattr(message, "raw_items"):
        return list(message.raw_items())
    return list(message.items())


@contextmanager
def _no_redirects_installed():
    opener = urllib.request.build_opener(_NoRedirectHandler)
    previous = getattr(urllib.request, "_opener", None)
    urllib.request.install_opener(opener)
    try:
        yield
    finally:
        if previous is None:
            urllib.request._opener = None
        else:
            urllib.request.install_opener(previous)
