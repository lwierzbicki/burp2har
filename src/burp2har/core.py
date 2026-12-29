"""Convert a Burp Suite "Save items -> XML" export into a HAR 1.2 file.

Pure conversion logic. The ``click`` entry point lives in ``cli.py``.

Burp export path:
  Proxy -> HTTP history -> select items -> right click -> Save items -> XML

Diagnostics are emitted as ``WARNING`` records on the ``burp2har`` logger. They
never contain header values, cookies, or body data.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import importlib
import json
import logging
import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from email.utils import parsedate_to_datetime
from typing import IO, Any
from urllib.parse import parse_qsl, urlparse
from zoneinfo import ZoneInfo

__version__ = "0.2.0"

logger = logging.getLogger("burp2har")

Header = tuple[str, str]
Warn = Callable[[str], None]
Source = str | os.PathLike[str] | IO[bytes]
EntryFilter = Callable[[dict[str, Any]], bool]


class ItemError(ValueError):
    """A single ``<item>`` could not be converted."""


class _ContentDecodeError(Exception):
    """A response body could not be decoded per its ``Content-Encoding``."""


@dataclass
class ConvertStats:
    """Counters for one conversion run."""

    entries: int = 0  # entries written to the HAR
    skipped: int = 0  # items dropped because they could not be converted
    filtered: int = 0  # entries dropped by the entry filter


def _log_warning(msg: str) -> None:
    logger.warning("%s", msg)


def _text(elem: ET.Element | None, default: str = "") -> str:
    if elem is None or elem.text is None:
        return default
    return elem.text


def _is_base64(elem: ET.Element | None) -> bool:
    if elem is None:
        return False
    # Burp uses attribute base64="true"
    return elem.attrib.get("base64", "").lower() == "true"


def _b64decode_maybe(data: str) -> bytes:
    # Burp base64 blocks may contain whitespace/newlines. validate=True so
    # that garbage raises instead of being silently discarded.
    compact = "".join(data.split())
    return base64.b64decode(compact, validate=True)


def _safe_decode_utf8(data: bytes) -> tuple[str, str | None]:
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError:
        return base64.b64encode(data).decode("ascii"), "base64"


def _body_separator(raw: bytes) -> tuple[int, int, bytes] | None:
    """Locate the head/body separator: ``(head_end, body_start, line_ending)``.

    Whichever of ``\\r\\n\\r\\n`` and ``\\n\\n`` occurs first wins, so an LF-only
    head is not mis-split at a CRLF pair inside the body.
    """
    crlf = raw.find(b"\r\n\r\n")
    lf = raw.find(b"\n\n")
    if crlf != -1 and (lf == -1 or crlf < lf):
        return crlf, crlf + 4, b"\r\n"
    if lf != -1:
        return lf, lf + 2, b"\n"
    return None


def _split_http_message(
    raw: bytes, *, warn: Warn = _log_warning
) -> tuple[str, list[Header], bytes]:
    """Split raw HTTP message into (start_line, headers_list, body_bytes)."""
    sep = _body_separator(raw)
    if sep is None:
        # No body separator found
        lines = raw.splitlines()
        body = b""
    else:
        head_end, body_start, eol = sep
        lines = raw[:head_end].split(eol)
        body = raw[body_start:]

    if not lines:
        return "", [], body

    start_line = lines[0].decode("iso-8859-1", errors="replace").strip()
    headers: list[Header] = []
    for ln in lines[1:]:
        s = ln.decode("iso-8859-1", errors="replace").rstrip("\r\n")
        if not s.strip():
            continue
        if s[0] in " \t" and headers:
            # obs-fold continuation line: belongs to the previous header
            name, value = headers[-1]
            headers[-1] = (name, f"{value} {s.strip()}" if value else s.strip())
        elif ":" in s:
            name, value = s.split(":", 1)
            headers.append((name.strip(), value.lstrip()))
        else:
            warn("dropped a malformed header line (no colon)")
    return start_line, headers, body


def _compute_headers_size(raw: bytes) -> int:
    sep = _body_separator(raw)
    return len(raw) if sep is None else sep[1]


def _header_values(headers: list[Header], name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name]


def _first_header(headers: list[Header], name: str) -> str:
    values = _header_values(headers, name)
    return values[0] if values else ""


def _header_tokens(headers: list[Header], name: str) -> list[str]:
    """Comma-separated, lower-cased tokens across all headers called ``name``."""
    joined = ",".join(_header_values(headers, name))
    return [t.strip().lower() for t in joined.split(",") if t.strip()]


def _parse_cookie_header(header_value: str) -> list[dict[str, Any]]:
    """Split a ``Cookie`` header into HAR cookies without altering the values.

    Deliberately not ``http.cookies.SimpleCookie``: that parser stops at the
    first value it dislikes (JSON, for instance), unquotes values, and
    collapses duplicate names.
    """
    cookies: list[dict[str, Any]] = []
    for part in header_value.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, value = part.partition("=")
        cookies.append({"name": name.strip(), "value": value.strip()})
    return cookies


def _parse_set_cookie(header_value: str) -> dict[str, Any]:
    parts = [p.strip() for p in header_value.split(";")]
    cookie: dict[str, Any] = {
        "name": "",
        "value": "",
        "path": "",
        "domain": "",
        "httpOnly": False,
        "secure": False,
    }
    if parts:
        nv = parts[0].split("=", 1)
        cookie["name"] = nv[0].strip()
        cookie["value"] = nv[1].strip() if len(nv) > 1 else ""
    for attr in parts[1:]:
        al = attr.lower()
        if al == "httponly":
            cookie["httpOnly"] = True
        elif al == "secure":
            cookie["secure"] = True
        elif al.startswith("path="):
            cookie["path"] = attr[5:]
        elif al.startswith("domain="):
            cookie["domain"] = attr[7:]
        elif al.startswith("expires="):
            with contextlib.suppress(TypeError, ValueError):
                expires = parsedate_to_datetime(attr[8:].strip())
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=UTC)
                cookie["expires"] = expires.astimezone(UTC).isoformat().replace("+00:00", "Z")
        elif al.startswith("samesite="):
            cookie["sameSite"] = attr[9:].strip()
    return cookie


def _parse_request(
    raw_req: bytes,
    burp_url: str = "",
    *,
    scheme: str = "",
    warn: Warn = _log_warning,
) -> dict[str, Any]:
    """Parse raw HTTP request bytes into HAR request fields.

    ``burp_url`` (Burp's ``<url>``) is where the request was actually sent and
    wins over the ``Host`` header, which the tester may have tampered with.
    Without it the URL is rebuilt from the request target and ``Host``, using
    ``scheme`` (Burp's ``<protocol>``) or ``http``.
    """
    start_line, headers, body = _split_http_message(raw_req, warn=warn)

    method = "GET"
    path = "/"
    http_version = "HTTP/1.1"

    parts = start_line.split()
    if len(parts) >= 1:
        method = parts[0]
    if len(parts) >= 2:
        path = parts[1]
    if len(parts) >= 3:
        http_version = parts[2]

    host = _first_header(headers, "host")
    if burp_url:
        url = burp_url
    elif path.startswith(("http://", "https://")):
        url = path
    elif host:
        url = f"{scheme or 'http'}://{host}{path}"
    else:
        url = path

    # Query string (HAR wants array of name/value)
    parsed = urlparse(url)
    query = [{"name": k, "value": v} for k, v in parse_qsl(parsed.query, keep_blank_values=True)]

    cookies: list[dict[str, Any]] = []
    for value in _header_values(headers, "cookie"):
        cookies.extend(_parse_cookie_header(value))

    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": http_version,
        "cookies": cookies,
        "headers": [{"name": k, "value": v} for k, v in headers],
        "queryString": query,
    }

    # postData is optional in HAR 1.2 and must be omitted (not null) when absent
    if body:
        mime = _first_header(headers, "content-type")
        text, enc = _safe_decode_utf8(body)
        post_data: dict[str, Any] = {
            "mimeType": mime or "application/octet-stream",
            "text": text,
        }
        if enc == "base64":
            post_data["encoding"] = "base64"
        if enc is None and "application/x-www-form-urlencoded" in mime:
            post_data["params"] = [
                {"name": k, "value": v} for k, v in parse_qsl(text, keep_blank_values=True)
            ]
        request["postData"] = post_data

    request["headersSize"] = _compute_headers_size(raw_req) if raw_req else -1
    request["bodySize"] = len(body) if body else 0
    return request


def _dechunk(body: bytes) -> bytes | None:
    """Decode a ``Transfer-Encoding: chunked`` body; ``None`` if it is not one."""
    out = bytearray()
    pos = 0
    while True:
        eol = body.find(b"\n", pos)
        if eol == -1:
            return None
        size_field = body[pos:eol].split(b";", 1)[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            return None
        if size < 0:
            return None
        pos = eol + 1
        if size == 0:
            return bytes(out)
        if pos + size > len(body):
            return None
        out += body[pos : pos + size]
        pos += size
        if body[pos : pos + 2] == b"\r\n":
            pos += 2
        elif body[pos : pos + 1] == b"\n":
            pos += 1
        else:
            return None


def _optional_module(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def _inflate(data: bytes) -> bytes:
    try:
        return zlib.decompress(data, 15)
    except zlib.error:
        # Some servers send a raw deflate stream without the zlib wrapper
        return zlib.decompress(data, -15)


def _decode_content(data: bytes, encodings: list[str]) -> bytes:
    """Undo ``Content-Encoding`` codings (listed in the order they were applied)."""
    for enc in reversed(encodings):
        if enc == "identity":
            continue
        try:
            if enc in ("gzip", "x-gzip"):
                data = zlib.decompress(data, 47)
            elif enc == "deflate":
                data = _inflate(data)
            elif enc == "br":
                brotli = _optional_module("brotli")
                if brotli is None:
                    raise _ContentDecodeError("brotli support needs the 'brotli' package")
                try:
                    data = brotli.decompress(data)
                except brotli.error as e:
                    raise _ContentDecodeError("invalid br data") from e
            elif enc == "zstd":
                zstd = _optional_module("compression.zstd")
                if zstd is None:
                    raise _ContentDecodeError("zstd support needs Python 3.14+")
                try:
                    data = zstd.decompress(data)
                except zstd.ZstdError as e:
                    raise _ContentDecodeError("invalid zstd data") from e
            else:
                raise _ContentDecodeError(f"unsupported Content-Encoding {enc!r}")
        except zlib.error as e:
            raise _ContentDecodeError(f"invalid {enc} data") from e
    return data


def _parse_response(raw_resp: bytes, *, warn: Warn = _log_warning) -> dict[str, Any]:
    """Parse raw HTTP response bytes into HAR response fields."""
    if not raw_resp:
        # Some Burp items may not have a response
        return {
            "status": 0,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [],
            "content": {"size": 0, "mimeType": "", "text": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": 0,
        }

    start_line, headers, body = _split_http_message(raw_resp, warn=warn)

    http_version = "HTTP/1.1"
    status = 0
    status_text = ""

    parts = start_line.split(" ", 2)
    if len(parts) >= 1:
        http_version = parts[0]
    if len(parts) >= 2:
        try:
            status = int(parts[1])
        except ValueError:
            status = 0
    if len(parts) >= 3:
        status_text = parts[2]

    cookies = [_parse_set_cookie(v) for v in _header_values(headers, "set-cookie")]

    # Per the HAR spec content.size/text describe the decoded body, while
    # bodySize stays the size as transferred.
    decoded = body
    compression: int | None = None
    if body:
        if "chunked" in _header_tokens(headers, "transfer-encoding"):
            dechunked = _dechunk(body)
            if dechunked is None:
                warn("Transfer-Encoding is chunked but the body is not; kept as received")
            else:
                decoded = dechunked
        encodings = _header_tokens(headers, "content-encoding")
        if encodings:
            try:
                decoded = _decode_content(decoded, encodings)
                compression = len(decoded) - len(body)
            except _ContentDecodeError as e:
                warn(f"response body left compressed: {e}")

    text, enc = _safe_decode_utf8(decoded)
    content: dict[str, Any] = {
        "size": len(decoded),
        "mimeType": _first_header(headers, "content-type"),
        "text": text,
    }
    if enc == "base64":
        content["encoding"] = "base64"
    if compression is not None:
        content["compression"] = compression

    # Redirect URL if present
    redirect_url = ""
    if 300 <= status < 400:
        redirect_url = _first_header(headers, "location")

    return {
        "status": status,
        "statusText": status_text,
        "httpVersion": http_version,
        "cookies": cookies,
        "headers": [{"name": k, "value": v} for k, v in headers],
        "content": content,
        "redirectURL": redirect_url,
        "headersSize": _compute_headers_size(raw_resp),
        "bodySize": len(body) if body else 0,
    }


_MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}

# java.util.Date.toString(): "Mon Nov 06 15:30:12 CET 2023"
_BURP_TIME_RE = re.compile(
    r"^[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(\d{4})$"
)
_UTC_OFFSET_RE = re.compile(r"^(?:GMT|UTC)?([+-])(\d{1,2})(?::?(\d{2}))?$")

# Zone abbreviations as the JVM prints them, in minutes east of UTC.
_TZ_OFFSET_MINUTES = {
    "UTC": 0, "GMT": 0, "UT": 0, "Z": 0, "WET": 0,
    "WEST": 60, "BST": 60, "CET": 60, "MET": 60, "WAT": 60,
    "CEST": 120, "MEST": 120, "EET": 120, "SAST": 120, "CAT": 120,
    "EEST": 180, "MSK": 180, "TRT": 180, "EAT": 180, "IDT": 180,
    "GST": 240, "PKT": 300, "IST": 330, "ICT": 420, "WIB": 420,
    "SGT": 480, "HKT": 480, "AWST": 480, "PHT": 480,
    "JST": 540, "KST": 540, "ACST": 570, "AEST": 600, "ACDT": 630, "AEDT": 660,
    "NZST": 720, "NZDT": 780,
    "NDT": -150, "ADT": -180, "BRT": -180, "ART": -180, "NST": -210,
    "EDT": -240, "AST": -240, "CLT": -240,
    "EST": -300, "CDT": -300, "CST": -360, "MDT": -360,
    "MST": -420, "PDT": -420, "PST": -480, "AKDT": -480, "AKST": -540, "HST": -600,
}  # fmt: skip
# Abbreviations shared by several zones (CST: US Central / China; IST: India /
# Israel / Ireland; AST: Atlantic / Arabia). The table holds the JVM's reading.
_AMBIGUOUS_TZ = frozenset({"CST", "IST", "AST"})


def parse_timezone(spec: str) -> tzinfo:
    """Turn ``+02:00`` / ``UTC-5`` / ``Europe/Warsaw`` into a ``tzinfo``.

    Raises ``ValueError`` for anything that is neither an offset nor a known
    IANA zone.
    """
    spec = spec.strip()
    if spec.upper() in ("UTC", "GMT", "Z"):
        return UTC
    m = _UTC_OFFSET_RE.match(spec)
    if m:
        minutes = int(m.group(2)) * 60 + int(m.group(3) or 0)
        if minutes < 24 * 60:
            return timezone(timedelta(minutes=minutes if m.group(1) == "+" else -minutes))
    else:
        try:
            return ZoneInfo(spec)
        except (KeyError, ValueError, OSError):
            pass
    raise ValueError(
        f"unknown time zone {spec!r}: use an IANA name (Europe/Warsaw) or a UTC offset (+02:00)"
    )


def _format_offset(tz: tzinfo) -> str:
    offset = tz.utcoffset(None) or timedelta(0)
    minutes = int(offset.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    return f"UTC{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


def _resolve_tz_abbreviation(abbr: str, warn: Warn) -> tzinfo:
    m = _UTC_OFFSET_RE.match(abbr)
    if m:
        with contextlib.suppress(ValueError):
            return parse_timezone(abbr)
    minutes = _TZ_OFFSET_MINUTES.get(abbr.upper())
    if minutes is None:
        warn(f"unknown time zone {abbr!r} in <time>: read as UTC; set the time zone explicitly")
        return UTC
    tz = timezone(timedelta(minutes=minutes))
    if abbr.upper() in _AMBIGUOUS_TZ:
        warn(
            f"ambiguous time zone {abbr!r} in <time>: read as {_format_offset(tz)}; "
            "set the time zone explicitly if that is wrong"
        )
    return tz


def _parse_burp_time(
    elem_time_text: str,
    *,
    default_tz: tzinfo | None = None,
    warn: Warn = _log_warning,
) -> datetime:
    """Parse Burp ``<time>`` into an aware UTC ``datetime``.

    Accepts the ``java.util.Date`` string Burp writes
    (``Mon Nov 06 15:30:12 CET 2023``) and epoch seconds / milliseconds. With
    ``default_tz`` the wall-clock time is read in that zone and the zone
    abbreviation in the string is ignored. A missing or unparseable value
    falls back to the current time, with a warning.
    """
    s = elem_time_text.strip()
    if not s:
        warn("missing <time>: using the current time")
        return datetime.now(UTC)

    if s.lstrip("-").isdigit():
        t = int(s)
        try:
            # Heuristic: epoch ms are large (>= 10^12)
            return datetime.fromtimestamp(t / 1000.0 if t > 10**11 else t, tz=UTC)
        except (OverflowError, OSError, ValueError):
            warn("out-of-range epoch in <time>: using the current time")
            return datetime.now(UTC)

    m = _BURP_TIME_RE.match(s)
    month = _MONTHS.get(m.group(1).title()) if m else None
    if m and month:
        try:
            naive = datetime(
                int(m.group(7)),
                month,
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
            )
        except ValueError:
            naive = None
        if naive is not None:
            tz = default_tz or _resolve_tz_abbreviation(m.group(6), warn)
            return naive.replace(tzinfo=tz).astimezone(UTC)

    warn("unrecognized <time> format: using the current time")
    return datetime.now(UTC)


def build_entry_filter(
    *,
    status: str | None = None,
    url_filter: str | None = None,
    no_binary: bool = False,
) -> EntryFilter | None:
    """Build a predicate that keeps a HAR entry, or ``None`` when nothing filters.

    ``status`` is a comma-separated list of response status codes to keep,
    ``url_filter`` a regular expression searched in the request URL, and
    ``no_binary`` drops entries whose request or response body is binary
    (emitted base64-encoded). Raises ``ValueError`` on a malformed argument.
    """
    codes: set[int] | None = None
    if status is not None:
        codes = set()
        for token in status.split(","):
            token = token.strip()
            if not token.isdigit():
                raise ValueError(f"invalid status code {token!r}: expected e.g. 200,301,404")
            codes.add(int(token))

    pattern: re.Pattern[str] | None = None
    if url_filter is not None:
        try:
            pattern = re.compile(url_filter)
        except re.error as e:
            raise ValueError(f"invalid URL regular expression: {e}") from e

    if codes is None and pattern is None and not no_binary:
        return None

    def keep(entry: dict[str, Any]) -> bool:
        request, response = entry["request"], entry["response"]
        if codes is not None and response["status"] not in codes:
            return False
        if pattern is not None and not pattern.search(request["url"]):
            return False
        return not (
            no_binary
            and (
                request.get("postData", {}).get("encoding") == "base64"
                or response["content"].get("encoding") == "base64"
            )
        )

    return keep


def _decode_block(elem: ET.Element | None) -> bytes:
    if elem is None or not elem.text:
        return b""
    if _is_base64(elem):
        try:
            return _b64decode_maybe(elem.text)
        except binascii.Error as e:
            raise ItemError(f"invalid base64 in <{elem.tag}>: {e}") from e
    return elem.text.encode("utf-8", errors="replace")


def _item_to_entry(
    item: ET.Element, *, default_tz: tzinfo | None, warn: Warn, time_warn: Warn
) -> dict[str, Any]:
    """Convert one ``<item>`` into a HAR entry (without ``pageref``)."""
    started = _parse_burp_time(_text(item.find("time")), default_tz=default_tz, warn=time_warn)

    raw_req = _decode_block(item.find("request"))
    raw_resp = _decode_block(item.find("response"))

    har_request = _parse_request(
        raw_req,
        _text(item.find("url")).strip(),
        scheme=_text(item.find("protocol")).strip().lower(),
        warn=warn,
    )
    har_response = _parse_response(raw_resp, warn=warn)

    # Burp doesn't provide a timing breakdown in this export, so set minimal defaults
    timings = {
        "blocked": -1,
        "dns": -1,
        "connect": -1,
        "send": 0,
        "wait": 0,
        "receive": 0,
        "ssl": -1,
    }

    entry: dict[str, Any] = {
        "startedDateTime": started.isoformat().replace("+00:00", "Z"),
        "time": sum(v for v in timings.values() if v >= 0),
        "request": har_request,
        "response": har_response,
        "cache": {},
        "timings": timings,
    }
    host_elem = item.find("host")
    server_ip = host_elem.attrib.get("ip", "").strip() if host_elem is not None else ""
    if server_ip:
        entry["serverIPAddress"] = server_ip
    comment = _text(item.find("comment")).strip()
    if comment:
        entry["comment"] = comment
    return entry


def _iter_items(source: Source) -> Iterator[ET.Element]:
    """Yield each ``<item>`` as soon as it is parsed, freeing it afterwards.

    Burp exports are ``<items><item>...</item></items>``; any layout with
    nested ``item`` tags is tolerated.
    """
    parser = ET.iterparse(source, events=("start", "end"))
    root: ET.Element | None = None
    try:
        for event, elem in parser:
            if event == "start":
                if root is None:
                    root = elem
            elif elem.tag == "item" and elem is not root:
                yield elem
                elem.clear()
                if root is not None:
                    root.clear()
    finally:
        close = getattr(parser, "close", None)  # Python 3.13+
        if close is not None:
            close()


def _iter_entries(
    source: Source,
    pages: dict[str, dict[str, Any]],
    stats: ConvertStats,
    *,
    strict: bool,
    default_tz: tzinfo | None,
    entry_filter: EntryFilter | None,
) -> Iterator[dict[str, Any]]:
    """Yield finished HAR entries, filling ``pages`` (hostname -> page) and ``stats``."""
    time_warnings: set[str] = set()

    for index, item in enumerate(_iter_items(source), 1):

        def warn(msg: str, _index: int = index) -> None:
            logger.warning("item %d: %s", _index, msg)

        def time_warn(msg: str, _index: int = index) -> None:
            # Every item of an export shares a time format: report each issue once
            if msg not in time_warnings:
                time_warnings.add(msg)
                logger.warning("%s (first seen at item %d, reported once)", msg, _index)

        try:
            entry = _item_to_entry(item, default_tz=default_tz, warn=warn, time_warn=time_warn)
        except ValueError as e:
            if strict:
                raise ItemError(f"item {index}: {e}") from e
            stats.skipped += 1
            warn(f"skipped: {e}")
            continue

        if entry_filter is not None and not entry_filter(entry):
            stats.filtered += 1
            continue

        # Group by hostname for pages
        hostname = urlparse(entry["request"]["url"]).hostname or "unknown"
        if hostname not in pages:
            pages[hostname] = {
                "id": f"page_{len(pages)}",
                "startedDateTime": entry["startedDateTime"],
                "title": hostname,
                "pageTimings": {"onContentLoad": -1, "onLoad": -1},
            }
        comment = entry.pop("comment", None)
        entry["pageref"] = pages[hostname]["id"]
        if comment is not None:
            entry["comment"] = comment

        stats.entries += 1
        yield entry


def _har_log(pages: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": "1.2",
        "creator": {"name": "burp2har", "version": __version__},
        "pages": pages,
    }


def burp_xml_to_har(
    xml_path: Source,
    *,
    strict: bool = False,
    default_tz: tzinfo | None = None,
    entry_filter: EntryFilter | None = None,
) -> dict[str, Any]:
    """Parse a Burp XML export (path or binary file object) into a HAR 1.2 dict.

    An item that cannot be converted is skipped with a warning, or raises
    ``ItemError`` when ``strict`` is set.
    """
    pages: dict[str, dict[str, Any]] = {}
    entries = list(
        _iter_entries(
            xml_path,
            pages,
            ConvertStats(),
            strict=strict,
            default_tz=default_tz,
            entry_filter=entry_filter,
        )
    )
    log = _har_log(list(pages.values()))
    log["entries"] = entries
    return {"log": log}


_ENTRY_INDENT = " " * 6
_LOG_TAIL = "\n  }\n}"


def _open_spool(directory: str) -> IO[str]:
    """Temporary file for entries, next to the output when that is writable."""
    try:
        return tempfile.TemporaryFile("w+", encoding="utf-8", dir=directory)
    except OSError:
        return tempfile.TemporaryFile("w+", encoding="utf-8")


def _write_har(out: IO[str], pages: list[dict[str, Any]], spool: IO[str], n_entries: int) -> None:
    """Write the HAR exactly as ``json.dump(har, indent=2, ensure_ascii=False)`` would."""
    head = json.dumps({"log": _har_log(pages)}, indent=2, ensure_ascii=False)
    out.write(head.removesuffix(_LOG_TAIL))
    out.write(',\n    "entries": [')
    if n_entries:
        out.write("\n")
        spool.seek(0)
        shutil.copyfileobj(spool, out)
        out.write("\n    ]")
    else:
        out.write("]")
    out.write(_LOG_TAIL)


def convert(
    xml_path: Source,
    output_path: str | os.PathLike[str],
    *,
    strict: bool = False,
    default_tz: tzinfo | None = None,
    entry_filter: EntryFilter | None = None,
) -> ConvertStats:
    """Convert the Burp XML at ``xml_path`` into a HAR file at ``output_path``.

    Items are streamed: neither the XML tree nor the HAR is held in memory.
    A regular output file is replaced atomically, so a failed run never leaves
    a truncated HAR behind.
    """
    output = os.fspath(output_path)
    # Device, FIFO, ...: cannot be replaced, so it is written straight through
    special = os.path.exists(output) and not os.path.isfile(output)
    # Resolve symlinks so the replace lands on the real file, not on the link
    target = output if special else os.path.realpath(output)
    pages: dict[str, dict[str, Any]] = {}
    stats = ConvertStats()

    with _open_spool(os.path.dirname(target)) as spool:
        for entry in _iter_entries(
            xml_path,
            pages,
            stats,
            strict=strict,
            default_tz=default_tz,
            entry_filter=entry_filter,
        ):
            if stats.entries > 1:
                spool.write(",\n")
            text = json.dumps(entry, indent=2, ensure_ascii=False)
            spool.write(_ENTRY_INDENT + text.replace("\n", "\n" + _ENTRY_INDENT))

        page_list = list(pages.values())
        if special:
            with open(target, "w", encoding="utf-8") as f:
                _write_har(f, page_list, spool, stats.entries)
            return stats

        partial = f"{target}.part"
        try:
            with open(partial, "w", encoding="utf-8") as f:
                _write_har(f, page_list, spool, stats.entries)
            os.replace(partial, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(partial)
    return stats
