# burp2har — Architecture & Design Notes

Tool-specific architecture and design decisions. User-facing behavior lives in
`README.md`; the roadmap lives in `TODO.md`; shared agent rules live in
`AGENTS.md`.

## What This Is

`burp2har` converts a Burp Suite "Save items -> XML" export into a HAR 1.2
file. Point it at a proxy-history XML export and it produces a standard HAR that
browser DevTools, Caido, `jq`, and HAR-consuming tooling (e.g. `har2disk`) can
read. Python 3.11+, `click` for the CLI, stdlib otherwise (plus optional `brotli`).

## Layout

`src/burp2har/` package:

- `core.py` — pure conversion logic. Parses raw HTTP request/response bytes into HAR objects, streams `<item>` elements into HAR entries, and writes the HAR (`convert`). It does not import `click`; diagnostics are `WARNING` records on the `burp2har` logger.
- `cli.py` — the `click` entry point. Declares the options, turns `--timezone` and the filter options into core objects, calls `convert`, attaches a logging handler that counts warnings (printing them under `-v`), and maps malformed XML, strict-mode item failures, and I/O errors to clean `ClickException`s.
- `__init__.py` — exposes `__version__` and the public API: `burp_xml_to_har`, `convert`, `build_entry_filter`, `parse_timezone`, `ConvertStats`, `ItemError`, `cli`.

Installed as the `burp2har` console command (`[project.scripts]`), not run as a script.

## Pipeline

```mermaid
flowchart LR
    A[Burp XML: path or stdin] --> B[_iter_items: iterparse, free each item]
    B --> C[_item_to_entry: decode blocks, parse request and response]
    C -->|ValueError| S[skip + warn, or ItemError under strict]
    C --> F{entry filter}
    F -->|dropped| X[stats.filtered]
    F -->|kept| P[assign page by hostname]
    P --> M[burp_xml_to_har: list in memory]
    P --> T[convert: spool file]
    T --> O[output.har.part, then atomic replace]
```

## Core functions (`core.py`)

- `burp_xml_to_har()` — in-memory conversion: returns the HAR 1.2 dict. Accepts a path or a binary file object.
- `convert()` — streaming conversion to a file; returns `ConvertStats` (`entries`, `skipped`, `filtered`).
- `_iter_items()` — `ET.iterparse` over the input, yielding each non-root `item` element at its end tag and clearing it (and the root) afterwards.
- `_iter_entries()` — shared by both entry points: converts each item, applies soft-failure handling and the entry filter, assigns pages, and updates the stats.
- `_item_to_entry()` — one `<item>` to one HAR entry: `<time>`, `<url>`, `<protocol>`, `<request>`, `<response>`, `<host ip>`, `<comment>`.
- `_split_http_message()` / `_body_separator()` — split raw bytes into `(start_line, headers, body)`; whichever of `\r\n\r\n` and `\n\n` comes first is the separator; header text is decoded as iso-8859-1 (lossless for bytes); folded continuation lines are joined to the previous header; a line without a colon is dropped with a warning.
- `_parse_request()` — raw request bytes to HAR request fields: URL (see below), query string, cookies, and `postData` (with `params` for `application/x-www-form-urlencoded`).
- `_parse_response()` — raw response bytes to HAR response fields: status line, `Set-Cookie`, de-chunking, content decoding, and `redirectURL` for 3xx.
- `_dechunk()` / `_decode_content()` — transfer and content decoding for response bodies.
- `_parse_cookie_header()` / `_parse_set_cookie()` — cookie parsing.
- `_parse_burp_time()` / `parse_timezone()` — `<time>` parsing and time zone resolution.
- `build_entry_filter()` — builds the keep-predicate for `--status`, `--url-filter`, and `--no-binary`.
- `_safe_decode_utf8()` — returns `(text, None)` for UTF-8 text, or `(base64, "base64")` for bytes that are not valid UTF-8.
- `_b64decode_maybe()` — whitespace-tolerant, validating base64 decode for Burp blocks.

## Key Design Decisions

- **URL source.** The entry URL is Burp's `<url>`, which records where the request was actually sent. The `Host` header is attacker-controlled during a test (Host header injection), so it is used only when `<url>` is absent, together with `<protocol>` for the scheme (default `http`). The header itself is always emitted unchanged.
- **Timestamps.** Burp writes `java.util.Date.toString()` (`Mon Nov 06 15:30:12 CET 2023`). It is parsed without `strptime` (no locale dependence) and the zone abbreviation is resolved through a fixed offset table, which also accepts `GMT+02:00` forms. Abbreviations shared by several zones (`CST`, `IST`, `AST`) take the JVM's traditional reading and warn; `--timezone` (`default_tz`) overrides the abbreviation entirely. Unknown abbreviations are read as UTC with a warning. Epoch seconds and milliseconds (heuristic `> 10**11`) are still accepted. A missing or unparseable value falls back to `datetime.now(UTC)` with a warning, because HAR requires `startedDateTime`.
- **Cookies.** The `Cookie` header is split on `;` and the first `=` only. `http.cookies.SimpleCookie` is not used: it stops silently at the first value it rejects (JSON, for example), unquotes values, and collapses duplicate names.
- **Header and body bytes.** Header bytes are decoded as `iso-8859-1` so every byte round-trips into a header string; bodies go through `_safe_decode_utf8` and fall back to base64 (`encoding = "base64"`) when not valid UTF-8.
- **Response decoding.** `content.size` and `content.text` describe the decoded body; `bodySize` stays the size as transferred, and `content.compression` is the difference. `Transfer-Encoding: chunked` is undone first, then the `Content-Encoding` codings in reverse order: `gzip`/`x-gzip`, `deflate` (zlib-wrapped, then raw), `identity`, `zstd` (stdlib `compression.zstd`, Python 3.14+), and `br` (optional `brotli` package). Both optional decoders are imported lazily by name. Anything undecodable is kept as received and reported with a warning.
- **Optional HAR fields.** `postData` is omitted, not `null`, when the request has no body. `serverIPAddress`, `comment`, and the cookie fields `expires` and `sameSite` appear only when Burp supplied a value.
- **Soft failures.** A `ValueError` while converting an item (invalid base64, unparseable URL) skips that item with a warning; `strict` turns it into `ItemError`, which the CLI reports with exit 1.
- **Warnings.** Emitted through `logging`, prefixed with the 1-based item number. They never contain header values, cookies, or body data. Timestamp warnings are reported once per distinct message, since every item of an export shares a format. The CLI prints a one-line count by default and each warning under `-v`.
- **Streaming.** `convert()` writes each entry to a temporary spool file (next to the output, falling back to the system temp directory) because `pages` precedes `entries` in the HAR and is only complete at the end. The final file is assembled into `<output>.part` and moved into place with `os.replace`, so an existing output survives a failed run. The result is byte-identical to `json.dump(har, indent=2, ensure_ascii=False)` of the in-memory HAR, which a test asserts. Symlinked outputs are resolved first; devices and FIFOs are written through directly. Measured on a 236 MB export (30,000 items): 27 MB peak RSS.
- **Pages.** Entries are grouped into HAR pages by hostname (`page_0`, `page_1`, ...) in order of first appearance; filtered-out entries create no pages.
- **Timings.** Burp's XML export carries no timing breakdown, so `timings` uses `-1`/`0` defaults and `entry.time` is the sum of the non-negative members.
- **CLI errors.** A missing input file, a bad `--timezone`, `--status`, or `--url-filter` value is a usage error (exit 2); malformed XML, I/O failures, and strict-mode item failures surface as `ClickException` (exit 1).

## Byte-level correctness

Byte-level correctness for raw HTTP bodies, encodings, timestamps, and headers is a hard invariant (see `AGENTS.md`). Header values and cookie values are emitted exactly as sent; bodies are either valid UTF-8 text or base64 of the exact bytes.

## Coding Conventions

- Python 3.11+ (`from __future__ import annotations`); type hints throughout,
  `mypy --strict` clean
- `str | None` / `dict[str, Any]` patterns for parsing functions
- Tests are offline by default; no live network calls

## Tests

```bash
make test       # or: pytest
```

- `tests/unit/test_unit.py` — unit tests covering the pure parsing helpers
- `tests/integration/test_integration.py` — end-to-end conversion and CLI tests via `click.testing.CliRunner`
- `tests/fixtures/burp_export.xml` — synthetic export in Burp's layout (DOCTYPE, CDATA, all item fields); the hosts are `.test` names and the credentials are made up

CI (`.github/workflows/ci.yml`) runs `ruff format --check`, `ruff check`,
`mypy --strict`, and the suite on Python 3.11–3.14 on every push and pull
request.
