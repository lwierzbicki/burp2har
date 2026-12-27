# TODO — burp2har

`src/burp2har/` package (`core.py` + `cli.py`) on the shared pentest-tools baseline, Python 3.11+.

## Missing Features

- **Golden test from a real Burp export:** `tests/fixtures/burp_export.xml` is synthetic, written to match Burp's export layout. Replace or complement it with a sanitized export from a current Burp release to confirm the `<time>` format, the HTTP/2 representation, and whether chunked bodies are stored as transferred.

- **HTTP/2 pseudo-header support:** messages in the HTTP/1-style form (`GET / HTTP/2`) convert correctly. If Burp can export raw pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`), `_parse_request` does not handle them. Confirm against a real export before implementing.

- **Request body decoding:** de-chunking and `Content-Encoding` handling apply to responses only.

- **`Set-Cookie` `Max-Age`:** not converted to `expires` (it needs the entry time as a reference).

- **stdout output:** accept `-o -` and move the status line to stderr in that mode.

- **Status ranges in `--status`:** accept `2xx` / `400-499`.

- **Decompressed-size cap:** response bodies are inflated without a limit, so a decompression bomb in an export can exhaust memory. The closed PR #1 (commit `3a3ab6a`) had `--max-decompressed-size MB` with a 100 MB default.

- **Options from the closed PR #1 that were not carried over:** `--no-bodies` (omit request and response bodies), `--no-pages` (no per-host page grouping), `-f/--force` (explicit overwrite), and `-q/--quiet`. Decide per option whether it is wanted before reimplementing; the old code is on `refs/pull/1/head`.
