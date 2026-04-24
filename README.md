# http-headers-grader

<p align="center">
  <img src="assets/logo.svg" alt="HTTP Headers Grader logo - Made by Abhirup Guha" width="720">
</p>

[![CI](https://github.com/fir3storm/http-headers-grader/actions/workflows/ci.yml/badge.svg)](https://github.com/fir3storm/http-headers-grader/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Grade the security posture of HTTP response headers from a Python CLI with no runtime dependencies.

## What It Does

`http-headers-grader` fetches one or more URLs with `urllib.request`, follows redirects by default,
and scores common browser-facing security headers. It produces either a readable text report or a
JSON array suitable for automation.

Implementation notes:

- Scores can include fractional values when cookie flags are only partially present, so totals are
  rendered with up to two decimal places.
- Input URLs using `http://` are capped at grade `D`, even if the site later redirects to HTTPS.
- Tests mock `urllib.request.urlopen` completely and never hit the network.

## Install

```bash
pip install -e ".[dev]"
```

## Local Checks

Pytest is configured for the `src` layout, so tests can run from a fresh checkout without an
editable install once pytest is available:

```bash
python -m pytest
```

Run lint and formatting checks locally with Ruff:

```bash
python -m ruff check .
python -m ruff format --check .
```

On Windows PowerShell, run tests plus both Ruff checks with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1
```

To remove ignored generated artifacts without deleting a local virtual environment:

```powershell
Remove-Item -Recurse -Force .ruff_cache, .tmp, .piptmp*, .pipfixed*, .pipprobe*, pytest-cache-files-* -ErrorAction SilentlyContinue
```

## Usage

```bash
http-headers-grader https://secure.example https://legacy.example
```

```bash
http-headers-grader --format json --timeout 5 \
  https://app.example https://old-http.example
```

Hypothetical outcomes:

- `https://secure.example` might earn `A+` with HSTS preload, a strict CSP, and fully flagged
  cookies.
- `http://old-http.example` might land at `F` because it starts on HTTP and misses most headers.

## Flag Reference

| Flag | Description |
| --- | --- |
| `URL ...` | One or more URLs to grade, processed sequentially. |
| `--timeout SECS` | Socket timeout passed to `urllib.request.urlopen` (default `10`). |
| `--follow-redirects` | Follow redirects up to 5 hops. Enabled by default. |
| `--no-follow-redirects` | Stop on the first redirect response instead of following it. |
| `--format {text,json}` | Choose human-readable text output or machine-readable JSON. |
| `--user-agent STRING` | Override the default `http-headers-grader/0.1.0` user agent. |
| `--version` | Print the CLI version and exit. |

## Rubric

| Header / Control | Points | Notes |
| --- | ---: | --- |
| `Strict-Transport-Security` | 20 | Bonus `+5` if `preload` is present and `max-age >= 15768000`. |
| `Content-Security-Policy` | 25 | Deduct `10` for `unsafe-inline` in `script-src` or `default-src`. Deduct `5` for `unsafe-eval`. |
| `X-Frame-Options` or CSP `frame-ancestors` | 10 | Either control satisfies the clickjacking requirement. |
| `X-Content-Type-Options=nosniff` | 5 | Full credit only for `nosniff`. |
| `Referrer-Policy` | 10 | Full credit for `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`; half credit for `origin`, `origin-when-cross-origin`; zero for `unsafe-url`. |
| `Permissions-Policy` | 10 | Full credit if present and restricts at least one of `geolocation`, `camera`, or `microphone` to `()` or `self`; otherwise `5` if present. |
| `Cross-Origin-Opener-Policy` | 5 | Credit when present. |
| `Cross-Origin-Embedder-Policy` | 5 | Credit when present. |
| `Cross-Origin-Resource-Policy` | 5 | Credit when present. |
| Cookie flags on `Set-Cookie` | 5 | Aggregated proportionally across `Secure`, `HttpOnly`, and `SameSite`. |

Grade bands:

- `A+` for scores `>= 100`
- `A` for scores `90-99`
- `B` for scores `80-89`
- `C` for scores `70-79`
- `D` for scores `60-69`
- `F` for scores `< 60`

Exit codes:

- `0` when every graded URL is `B` or better
- `1` when any graded URL is below `B`
- `2` on fatal CLI or fetch errors

## Limitations

- The tool inspects response headers only; it does not validate HTML, JavaScript, or TLS settings.
- Redirect handling stops after five hops.
- Cookie scoring is proportional, not vulnerability-exploit aware; it checks flag presence rather than
  business logic.
- Header quality is judged with a pragmatic rubric, not as a substitute for a full security review.

## License

Apache-2.0. See [LICENSE](LICENSE).

---

Powered by **Abhirup Guha**.
