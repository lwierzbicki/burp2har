# Contributing

burp2har is open source, not open contribution. External pull requests and suggested code patches or implementations are not needed or accepted, and pull requests are restricted to the maintainer.

## What helps

Open an [Issue](https://github.com/lwierzbicki/burp2har/issues) with any of:

- a clear bug report with reproduction steps;
- a test case: the smallest redacted Burp XML export that shows the problem, and the output you expected;
- real-world diagnostics: `burp2har --version`, the Python version, the Burp Suite version, the exact command line, and the full error or warning output;
- a feature or design direction: what you are trying to do and why the current behavior gets in the way.

Describe the problem rather than the fix. Code attached to an issue is not merged.

## Before you post

Never attach captured target traffic, credentials, cookies, or client data. Redact first, or rebuild the case from synthetic data.

Report security problems privately, as described in [SECURITY.md](SECURITY.md).
