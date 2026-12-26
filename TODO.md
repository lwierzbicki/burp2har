# TODO — burp2har

`src/burp2har/` package (`core.py` + `cli.py`) on the shared pentest-tools baseline, Python 3.11+.

## Missing Features

- **Golden test from a real Burp export:** `tests/fixtures/burp_export.xml` is synthetic, written to match Burp's export layout. Replace or complement it with a sanitized export from a current Burp release to confirm the `<time>` format, the HTTP/2 representation, and whether chunked bodies are stored as transferred.

- **HTTP/2 pseudo-header support:** messages in the HTTP/1-style form (`GET / HTTP/2`) convert correctly. If Burp can export raw pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`), `_parse_request` does not handle them. Confirm against a real export before implementing.

- **Request body decoding:** de-chunking and `Content-Encoding` handling apply to responses only.

- **`Set-Cookie` `Max-Age`:** not converted to `expires` (it needs the entry time as a reference).

- **stdout output:** accept `-o -` and move the status line to stderr in that mode.

- **Status ranges in `--status`:** accept `2xx` / `400-499`.
