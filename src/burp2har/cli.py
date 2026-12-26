"""click entry point for burp2har. Argument parsing only — logic is in core."""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from pathlib import Path

import click

from .core import ItemError, __version__, build_entry_filter, convert, logger, parse_timezone


class _WarningReporter(logging.Handler):
    """Counts core warnings and, under ``-v``, prints them to stderr."""

    def __init__(self, *, verbose: bool) -> None:
        super().__init__(logging.WARNING)
        self.verbose = verbose
        self.count = 0

    def emit(self, record: logging.LogRecord) -> None:
        self.count += 1
        if self.verbose:
            click.echo(f"[!] {record.getMessage()}", err=True)


@click.command(context_settings=dict(help_option_names=["-h", "--help"]))
@click.version_option(version=__version__, prog_name="burp2har")
@click.option(
    "-i",
    "--input",
    "input_xml",
    required=True,
    type=click.Path(exists=True, dir_okay=False, readable=True, allow_dash=True, path_type=Path),
    help="Burp XML file exported via 'Save items -> XML', or '-' to read stdin.",
)
@click.option(
    "-o",
    "--output",
    "output_har",
    default="output.har",
    show_default=True,
    type=click.Path(dir_okay=False, path_type=Path),
    help="Output HAR path.",
)
@click.option(
    "--timezone",
    "tz_name",
    metavar="TZ",
    help="Time zone of the Burp <time> values, as an IANA name (Europe/Warsaw) or UTC offset "
    "(+02:00). Overrides the zone abbreviation in the export, which can be ambiguous (CST, IST).",
)
@click.option(
    "--status",
    metavar="CODES",
    help="Keep only entries with these response status codes, comma-separated (200,301,404).",
)
@click.option(
    "--url-filter",
    metavar="REGEX",
    help="Keep only entries whose request URL matches this regular expression.",
)
@click.option(
    "--no-binary",
    is_flag=True,
    default=False,
    help="Skip entries whose request or response body is binary.",
)
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Abort on the first item that cannot be converted instead of skipping it.",
)
@click.option(
    "-v", "--verbose", is_flag=True, default=False, help="Print each warning and a summary."
)
def cli(
    input_xml: Path,
    output_har: Path,
    tz_name: str | None,
    status: str | None,
    url_filter: str | None,
    no_binary: bool,
    strict: bool,
    verbose: bool,
) -> None:
    """Convert a Burp Suite XML export (Save items -> XML) to a HAR 1.2 file.

    Items that cannot be converted are skipped with a warning; warnings are
    counted on stderr and listed with -v.
    """
    try:
        default_tz = parse_timezone(tz_name) if tz_name else None
    except ValueError as e:
        raise click.BadParameter(str(e), param_hint="--timezone") from e
    try:
        entry_filter = build_entry_filter(status=status, url_filter=url_filter, no_binary=no_binary)
    except ValueError as e:
        raise click.UsageError(str(e)) from e

    from_stdin = str(input_xml) == "-"
    reporter = _WarningReporter(verbose=verbose)
    logger.addHandler(reporter)
    try:
        stats = convert(
            click.open_file("-", "rb") if from_stdin else input_xml,
            output_har,
            strict=strict,
            default_tz=default_tz,
            entry_filter=entry_filter,
        )
    except ET.ParseError as e:
        # malformed XML surfaces as a clean, actionable CLI error (exit 1)
        raise click.ClickException(f"Invalid XML: {e}") from e
    except ItemError as e:
        raise click.ClickException(f"{e} (--strict)") from e
    except OSError as e:
        # filesystem failures (unreadable input, unwritable path, full disk)
        raise click.ClickException(f"I/O error: {e}") from e
    finally:
        logger.removeHandler(reporter)

    click.echo(f"[+] Wrote HAR: {output_har}")
    if verbose:
        click.echo(
            f"[*] {stats.entries} entries written, {stats.filtered} filtered out, "
            f"{stats.skipped} skipped, {reporter.count} warning(s)",
            err=True,
        )
    elif reporter.count:
        click.echo(
            f"[!] {reporter.count} warning(s), {stats.skipped} item(s) skipped; "
            "re-run with -v for details",
            err=True,
        )


if __name__ == "__main__":
    cli()
