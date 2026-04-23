# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import sys
from urllib.parse import urlparse

from http_headers_grader import __version__, fetcher, report, rubric, scoring


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Grade HTTP response headers for one or more URLs."
    )
    parser.add_argument("urls", nargs="+", help="One or more URLs to grade.")
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds.")
    parser.add_argument(
        "--follow-redirects",
        dest="follow_redirects",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Follow redirects up to five hops (enabled by default).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    parser.add_argument(
        "--user-agent",
        default=fetcher.DEFAULT_USER_AGENT,
        help="Override the request User-Agent header.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} — powered by Abhirup Guha",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    reports: list[report.UrlReport] = []
    for url in args.urls:
        try:
            fetched = fetcher.fetch_url(
                url,
                timeout=args.timeout,
                follow_redirects=args.follow_redirects,
                user_agent=args.user_agent,
            )
        except fetcher.FetchError as exc:
            print(f"fatal: {url}: {exc}", file=sys.stderr)
            return 2

        details = rubric.grade_headers(fetched.headers)
        summary = scoring.summarize_score(details, insecure_scheme=_is_insecure_url(url))
        reports.append(
            report.UrlReport(
                url=url,
                final_url=fetched.final_url,
                status_code=fetched.status_code,
                grade=summary.grade,
                score=summary.total_score,
                details=details,
            )
        )

    output = report.format_json(reports) if args.format == "json" else report.format_text(reports)
    print(output)
    return 0 if all(scoring.is_passing_grade(item.grade) for item in reports) else 1


def _is_insecure_url(url: str) -> bool:
    return urlparse(url).scheme.lower() == "http"
