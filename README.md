# burp2har

[![CI](https://github.com/lwierzbicki/burp2har/actions/workflows/ci.yml/badge.svg)](https://github.com/lwierzbicki/burp2har/actions/workflows/ci.yml)

Convert a Burp Suite XML export into a HAR (HTTP Archive 1.2) file.

Point it at a `Save items → XML` export from Burp Suite and it produces a
standard HAR that browser DevTools, Caido, `jq`, and HAR-consuming tooling can
read.

## Why

Burp Suite exports proxy history as its own XML format, but most downstream
tooling speaks HAR. `burp2har` bridges the two offline — no running Burp, no
Burp Suite Professional — so an XML export can be turned into a portable HAR
anywhere Python runs.

## Installation

From PyPI (puts a `burp2har` command on your PATH):

```bash
pipx install burp2har   # or: pip install burp2har
```

From a checkout:

```bash
pip install .
```

For development (editable install with test/lint/type tooling):

```bash
pip install -e ".[dev]"   # or: make setup
```

## Usage

```bash
burp2har -i input.xml -o output.har
burp2har -i input.xml -o output.har -v              # list every warning on stderr
burp2har -i input.xml --timezone Europe/Warsaw      # state the time zone of the export
burp2har -i input.xml --status 200,302 --url-filter '/api/' --no-binary
gunzip -c export.xml.gz | burp2har -i - -o output.har
```

| Option | Meaning |
|---|---|
| `-i`, `--input FILE` | Burp XML export, or `-` to read it from stdin. Required. |
| `-o`, `--output FILE` | Output HAR path. Default: `output.har`. |
| `--timezone TZ` | Time zone of the Burp `<time>` values, as an IANA name (`Europe/Warsaw`) or a UTC offset (`+02:00`). Overrides the zone abbreviation found in the export. |
| `--status CODES` | Keep only entries with these response status codes (`200,301,404`). |
| `--url-filter REGEX` | Keep only entries whose request URL matches the regular expression. |
| `--no-binary` | Skip entries whose request or response body is binary. |
| `--strict` | Abort on the first item that cannot be converted instead of skipping it. |
| `-v`, `--verbose` | Print each warning and a run summary to stderr. |

Exit codes: `0` success, `1` conversion failure (malformed XML, I/O error, or a bad item under `--strict`), `2` usage error (missing input file, invalid option value).

An item that cannot be converted (for example invalid base64) is skipped and the rest of the export is still converted. Without `-v` a single line on stderr reports how many warnings were raised and how many items were skipped. Warnings name the item number and the problem; they never include header values, cookies, or body data.

### Export from Burp Suite

`Proxy → HTTP history → select items → right-click → Save items → XML`

The resulting HAR can be loaded into browser DevTools, imported into tools like Caido, processed with `jq`, or piped into a HAR extractor such as [`har2disk`](https://github.com/lwierzbicki/har2disk) to mirror responses to disk.

### Time zones

Burp writes `<time>` as a local date string with a zone abbreviation (`Mon Nov 06 15:30:12 CET 2023`). `burp2har` converts it to UTC using a built-in table of abbreviations; epoch seconds and milliseconds are accepted too. Some abbreviations are shared by several zones: `CST` is read as US Central (UTC-06:00), `IST` as India (UTC+05:30), and `AST` as Atlantic (UTC-04:00), each with a warning. If the export was made elsewhere, for example in China or Israel, pass `--timezone` with the zone of the machine that ran Burp. An unknown abbreviation is read as UTC with a warning. A missing or unparseable `<time>` falls back to the current time with a warning.

## Features

- Streams the export: memory use stays flat regardless of file size, and the output file is replaced atomically, so a failed run never leaves a truncated HAR
- Takes the request URL from Burp's `<url>` (where the request was actually sent), so a tampered `Host` header does not change it; the header itself is preserved as sent
- Handles both `\r\n` and `\n` line endings, and folded header lines
- Decodes base64-encoded request/response blocks (`base64="true"` attribute)
- Decodes `Transfer-Encoding: chunked` response bodies
- Decompresses `gzip`, `deflate` (zlib-wrapped or raw), and `zstd` (Python 3.14+) response bodies, including stacked codings, plus `br` when the optional `brotli` package is installed (`pip install "burp2har[brotli]"`); `content.size` is the decoded length
- Parses `Cookie` headers without altering values (JSON, quoted, and duplicate cookies are kept)
- Parses `Set-Cookie` headers including `HttpOnly`/`Secure`/`Expires`/`SameSite`
- Populates `postData.params` for `application/x-www-form-urlencoded` bodies
- Computes `headersSize` from raw bytes
- Groups entries into HAR pages by hostname
- Fills `serverIPAddress` from Burp's `<host ip>` and the entry `comment` from Burp's `<comment>`
- Binary bodies that fail UTF-8 decoding are base64-encoded in the HAR output

## Requirements

- Python 3.11+
- `click>=8.1` (the only required runtime dependency)
- Optional: `brotli>=1.0` to decode `br` response bodies

## Development

Source lives under `src/burp2har/` — `core.py` (pure conversion logic) and
`cli.py` (the `click` entry point). Common tasks run through the `Makefile`:

```bash
make setup      # venv + editable install with dev extras
make format     # ruff format + ruff check --fix
make lint       # ruff check
make typecheck  # mypy --strict
make test       # pytest with coverage
make build      # sdist + wheel
```

## Tests

```bash
make test       # or: pytest
```

Unit tests cover the pure parsers; integration tests exercise conversion and the CLI end to end, including a synthetic export laid out like Burp's (`tests/fixtures/burp_export.xml`). Coverage ≥ 80% on core logic.

## Known Limitations

- Burp's XML export carries no timing data, so every entry has `time` 0 and placeholder `timings`
- A response body in an encoding that cannot be decoded (`br` without the `brotli` package, `zstd` before Python 3.14, or corrupt data) is kept as received, with a warning
- Request bodies are not de-chunked or decompressed
- HTTP/2 messages are read in the HTTP/1-style form (`GET / HTTP/2` plus a `Host` header); a request written with raw pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`) is not handled
- `Set-Cookie` `Max-Age` is not converted to an expiry time
- Entries are spooled to a temporary file next to the output, so a conversion briefly needs about twice the HAR size in free disk space
- The HAR is written to a file; there is no stdout mode (`-o /dev/stdout` works on Unix, but the status line is printed to stdout as well)

## Philosophy

burp2har is an opinionated, open-source (not open-contribution) project, so external pull requests and suggested code patches or implementations are not needed or accepted (pull requests are restricted to the maintainer). What genuinely helps is opening an [Issue](https://github.com/lwierzbicki/burp2har/issues) with clear bug reports and reproduction steps, test cases, real-world diagnostics (including `burp2har --version`, the Burp Suite version, and a redacted export that reproduces the problem), or feature and design directions. Security problems go through [SECURITY.md](SECURITY.md) instead.

## Acknowledgments

- The [HAR 1.2 specification](http://www.softwareishard.com/blog/har-12-spec/)
  by Jan Odvárko — the output format this tool targets.
- [Burp Suite](https://portswigger.net/burp) by PortSwigger — the source of the
  XML export format that `burp2har` reads.

## License

[MIT](LICENSE) © 2026 Lukasz Wierzbicki
