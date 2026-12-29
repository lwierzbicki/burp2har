# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-29

First release on PyPI.

### Fixed
- Burp's date-string `<time>` (`Mon Nov 06 15:30:12 CET 2023`) is now parsed and converted to UTC. It previously fell back to the current time without any warning.
- The entry URL now comes from Burp's `<url>` instead of the `Host` header, so a tampered `Host` header no longer changes the URL or the page an entry is grouped under.
- `Cookie` headers are split without `http.cookies.SimpleCookie`, which silently dropped every cookie after the first value it rejected, unquoted values, and collapsed duplicate names.
- An item with invalid base64 no longer aborts the run with a traceback: it is skipped with a warning. Invalid base64 characters are no longer silently discarded.
- `Transfer-Encoding: chunked` response bodies are de-chunked, raw (headerless) `deflate` bodies are inflated, and stacked `Content-Encoding` values are handled.
- `postData` is omitted for requests without a body instead of being written as `null`.
- An LF-only message head is no longer mis-split when the body contains `\r\n\r\n`.
- Folded header lines are joined to their header instead of being dropped.
- A failed run no longer leaves a truncated output file, or overwrites an existing one.

### Added
- `--strict`: abort (exit 1) on the first item that cannot be converted.
- `--timezone TZ`: state the time zone of the export, overriding its zone abbreviation.
- `--status`, `--url-filter`, `--no-binary`: filter the entries written to the HAR.
- `-i -` reads the export from stdin.
- Streaming conversion: memory use no longer grows with the size of the export.
- `zstd` response bodies are decoded on Python 3.14+, and `br` bodies when the new optional `brotli` extra is installed.
- `serverIPAddress` (from `<host ip>`), entry `comment` (from `<comment>`), and cookie `expires` / `sameSite`.
- A warning summary line on stderr when warnings were raised; `-v` lists each one and prints run counts.
- Public API: `build_entry_filter`, `parse_timezone`, `ConvertStats`, `ItemError`. `burp_xml_to_har` and `convert` accept a binary file object, and `convert` returns `ConvertStats`.
- Python 3.14 in the CI matrix and classifiers.

### Changed
- Warnings are emitted through the `burp2har` logger and no longer include header or cookie values. `core.py` no longer imports `click`.
- **Breaking (Python API):** `burp_xml_to_har` and `convert` no longer take `verbose`; the private helpers (`_parse_request` and others) are no longer re-exported from the package root, and `_parse_request`'s `fallback_url` parameter is now `burp_url`.
- I/O failures are reported as `I/O error: ...` (previously always `Failed to write output HAR: ...`, even for read failures).
- Undecodable compressed bodies, malformed header lines, and timestamp fallbacks now raise warnings instead of passing silently.
- Packaging: SPDX `license = "MIT"` with `license-files`; the build now requires `setuptools>=77`.

## [0.1.0] - 2026-10-05

First packaged release. The previously single-file `burp2har.py` script is
migrated onto the shared pentest-tools baseline. Conversion behavior is
unchanged — for the same Burp XML input the HAR output is byte-identical to the
pre-package script, with the sole exception of the `log.creator` block (see
below).

### Changed
- **Breaking:** minimum Python raised to 3.11 (was 3.10).
- Moved the single-file script to a `src/burp2har/` package: `core.py` (pure
  conversion logic plus the `convert` file-writing orchestration) and `cli.py`
  (the `click` entry point). The importable function names are unchanged.
- CLI is now built on `click` and installs as a `burp2har` console command via
  `pip install .` instead of being run as `python burp2har.py`. A missing input
  file is now reported by click as a usage error (exit 2); malformed XML still
  exits 1.
- `log.creator` is now `{"name": "burp2har", "version": "0.1.0"}` (was
  `{"name": "burp_xml_to_har.py", "version": "1.0"}`). This is the only change
  to the emitted HAR for a given input.
- Tests ported to `pytest` and split into `tests/unit/` and `tests/integration/`.

### Added
- `click>=8.1` as the sole runtime dependency.
- `pyproject.toml` with full metadata, `ruff` (lint/format) and `mypy --strict`
  configuration; `core.py` and `cli.py` are now fully type-annotated.
- `Makefile` (`setup`/`format`/`lint`/`typecheck`/`test`/`build`), CI matrix
  (3.11–3.13 with a `ruff format --check` gate), release workflow (PyPI Trusted
  Publishing), `CONTRIBUTING.md`, `SECURITY.md`, `NOTES.md`, and this changelog.
- Full agent-config surface (`AGENTS.md`, `CLAUDE.md`, `opencode.json`, `.codex`,
  `.claude/`, `.opencode/`, vendored `.agents/skills/run-tests`).
