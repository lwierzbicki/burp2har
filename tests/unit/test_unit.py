"""Unit tests for the pure parsing helpers in ``burp2har.core``."""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import zlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from burp2har.core import (
    _b64decode_maybe,
    _compute_headers_size,
    _dechunk,
    _parse_burp_time,
    _parse_request,
    _parse_response,
    _parse_set_cookie,
    _safe_decode_utf8,
    _split_http_message,
    build_entry_filter,
    parse_timezone,
)

pytestmark = pytest.mark.unit


class TestSplitHttpMessage:
    def test_crlf(self):
        raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Foo: bar\r\n\r\nbody"
        start, headers, body = _split_http_message(raw)
        assert start == "GET / HTTP/1.1"
        assert headers == [("Host", "example.com"), ("X-Foo", "bar")]
        assert body == b"body"

    def test_lf_only(self):
        raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Foo: bar\r\n\r\nbody"
        # simulate LF-only by replacing \r\n with \n
        raw_lf = raw.replace(b"\r\n", b"\n")
        start, headers, body = _split_http_message(raw_lf)
        assert start == "GET / HTTP/1.1"
        # No trailing \r on values
        for name, value in headers:
            assert not value.endswith("\r"), f"Header {name!r} value has trailing \\r: {value!r}"
        assert body == b"body"

    def test_no_separator(self):
        raw = b"GET / HTTP/1.1\r\nHost: example.com"
        _start, _headers, body = _split_http_message(raw)
        assert body == b""

    def test_empty(self):
        start, headers, body = _split_http_message(b"")
        assert start == ""
        assert headers == []
        assert body == b""


class TestComputeHeadersSize:
    def test_crlf(self):
        raw = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nbody"
        assert _compute_headers_size(raw) == raw.index(b"\r\n\r\n") + 4

    def test_lf(self):
        raw = b"GET / HTTP/1.1\nHost: x\n\nbody"
        assert _compute_headers_size(raw) == raw.index(b"\n\n") + 2

    def test_no_separator(self):
        raw = b"GET / HTTP/1.1"
        assert _compute_headers_size(raw) == len(raw)


class TestB64DecodeMaybe:
    def test_tolerates_whitespace(self):
        encoded = base64.b64encode(b"hello world").decode()
        chunked = encoded[:4] + "\n" + encoded[4:]
        assert _b64decode_maybe(chunked) == b"hello world"


class TestSafeDecodeUtf8:
    def test_text(self):
        assert _safe_decode_utf8(b"hello") == ("hello", None)

    def test_binary_falls_back_to_base64(self):
        data = b"\xff\xfe\x00"
        text, enc = _safe_decode_utf8(data)
        assert enc == "base64"
        assert base64.b64decode(text) == data


class TestParseSetCookie:
    def test_httponly_secure_samesite(self):
        c = _parse_set_cookie("session=abc; Path=/; HttpOnly; Secure; SameSite=Strict")
        assert c["name"] == "session"
        assert c["value"] == "abc"
        assert c["path"] == "/"
        assert c["httpOnly"] is True
        assert c["secure"] is True

    def test_no_flags(self):
        c = _parse_set_cookie("name=value")
        assert c["name"] == "name"
        assert c["value"] == "value"
        assert c["httpOnly"] is False
        assert c["secure"] is False

    def test_domain(self):
        c = _parse_set_cookie("id=1; Domain=example.com")
        assert c["domain"] == "example.com"


class TestParseRequest:
    def test_basic_get(self):
        raw = b"GET /path?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\n\r\n"
        r = _parse_request(raw)
        assert r["method"] == "GET"
        assert "example.com" in r["url"]
        assert len(r["queryString"]) == 2
        assert r["queryString"][0] == {"name": "a", "value": "1"}

    def test_post_form_encoded(self):
        body = b"user=alice&pass=secret"
        raw = (
            b"POST /login HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"\r\n" + body
        )
        r = _parse_request(raw)
        assert r["postData"] is not None
        assert "params" in r["postData"]
        params = {p["name"]: p["value"] for p in r["postData"]["params"]}
        assert params["user"] == "alice"
        assert params["pass"] == "secret"

    def test_delete_with_body(self):
        raw = b"DELETE /resource/1 HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{}"
        r = _parse_request(raw)
        assert r["method"] == "DELETE"
        assert r["postData"] is not None
        assert r["postData"]["text"] == "{}"

    def test_headers_size_computed(self):
        raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        r = _parse_request(raw)
        assert r["headersSize"] > 0
        assert r["headersSize"] == len(raw)  # no body, so all bytes are header

    def test_cookie_header_parsed(self):
        raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nCookie: a=1; b=2\r\n\r\n"
        r = _parse_request(raw)
        names = {c["name"]: c["value"] for c in r["cookies"]}
        assert names == {"a": "1", "b": "2"}

    def test_absolute_request_target_kept(self):
        raw = b"GET http://proxy.example/x HTTP/1.1\r\nHost: example.com\r\n\r\n"
        r = _parse_request(raw)
        assert r["url"] == "http://proxy.example/x"

    def test_scheme_from_burp_protocol(self):
        raw = b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"
        r = _parse_request(raw, scheme="https")
        assert r["url"] == "https://example.com/x"

    def test_no_host_uses_fallback(self):
        raw = b"GET /x HTTP/1.1\r\n\r\n"
        r = _parse_request(raw, "https://example.com/x")
        assert r["url"] == "https://example.com/x"

    def test_empty_request(self):
        r = _parse_request(b"")
        assert r["headersSize"] == -1
        assert r["bodySize"] == 0


class TestParseResponse:
    def test_200_ok(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
        r = _parse_response(raw)
        assert r["status"] == 200
        assert r["statusText"] == "OK"
        assert r["content"]["text"] == "hello"

    def test_set_cookie_flags(self):
        raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz; HttpOnly; Secure\r\n\r\n"
        r = _parse_response(raw)
        assert len(r["cookies"]) == 1
        c = r["cookies"][0]
        assert c["name"] == "sid"
        assert c["value"] == "xyz"
        assert c["httpOnly"] is True
        assert c["secure"] is True

    def test_binary_body(self):
        body = b"\xff\xfe\x00\x01\x02"
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n" + body
        r = _parse_response(raw)
        assert r["content"].get("encoding") == "base64"
        assert base64.b64decode(r["content"]["text"]) == body

    def test_gzip_body(self):
        original = b"hello from gzip compression " * 20
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb") as f:
            f.write(original)
        compressed = buf.getvalue()

        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Encoding: gzip\r\n"
            b"\r\n" + compressed
        )
        r = _parse_response(raw)
        assert r["content"]["size"] == len(original)
        assert r["content"]["compression"] > 0
        assert r["content"]["text"] == original.decode()
        assert r["bodySize"] == len(compressed)

    def test_deflate_body(self):
        original = b"deflate payload " * 10
        co = zlib.compressobj(wbits=15)
        compressed = co.compress(original) + co.flush()
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Encoding: deflate\r\n"
            b"\r\n" + compressed
        )
        r = _parse_response(raw)
        assert r["content"]["size"] == len(original)
        assert r["content"]["text"] == original.decode()

    def test_corrupt_gzip_kept_as_is(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nnot-really-gzip"
        r = _parse_response(raw)
        assert "compression" not in r["content"]

    def test_redirect_url(self):
        raw = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/next\r\n\r\n"
        r = _parse_response(raw)
        assert r["redirectURL"] == "https://example.com/next"

    def test_non_numeric_status(self):
        raw = b"HTTP/1.1 ??? Weird\r\n\r\n"
        r = _parse_response(raw)
        assert r["status"] == 0

    def test_empty_response(self):
        r = _parse_response(b"")
        assert r["status"] == 0
        assert r["headersSize"] == -1

    def test_headers_size_computed(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
        r = _parse_response(raw)
        assert r["headersSize"] == raw.index(b"\r\n\r\n") + 4


class TestParseBurpTime:
    def test_epoch_millis(self):
        dt = _parse_burp_time("1700000000000")
        assert dt.year == 2023

    def test_epoch_seconds(self):
        dt = _parse_burp_time("1700000000")
        assert dt.year == 2023

    def test_empty_returns_now(self):
        dt = _parse_burp_time("")
        assert dt.tzinfo is not None

    def test_invalid_returns_now(self):
        dt = _parse_burp_time("not-a-time")
        assert dt.tzinfo is not None


# --- Regression tests -------------------------------------------------------


def _collect() -> tuple[list[str], Callable[[str], None]]:
    seen: list[str] = []
    return seen, seen.append


class TestBodySeparator:
    def test_lf_head_not_split_at_crlf_pair_in_body(self):
        raw = b"HTTP/1.1 200 OK\nX-A: 1\n\nline1\r\n\r\nline2"
        _start, headers, body = _split_http_message(raw)
        assert headers == [("X-A", "1")]
        assert body == b"line1\r\n\r\nline2"
        assert _compute_headers_size(raw) == raw.index(b"\n\n") + 2


class TestHeaderLines:
    def test_folded_header_is_joined(self):
        raw = b"GET / HTTP/1.1\r\nX-Long: part1\r\n\tpart2\r\n  part3\r\n\r\n"
        _start, headers, _body = _split_http_message(raw)
        assert headers == [("X-Long", "part1 part2 part3")]

    def test_line_without_colon_warns_without_echoing_it(self):
        seen, warn = _collect()
        raw = b"GET / HTTP/1.1\r\nsecret-token-value\r\nX-A: 1\r\n\r\n"
        _start, headers, _body = _split_http_message(raw, warn=warn)
        assert headers == [("X-A", "1")]
        assert len(seen) == 1
        assert "secret-token-value" not in seen[0]


class TestB64Strict:
    def test_garbage_raises(self):
        with pytest.raises(binascii.Error):
            _b64decode_maybe("!!!not base64!!!")


class TestCookieHeader:
    def test_values_are_kept_verbatim(self):
        raw = (
            b"GET / HTTP/1.1\r\nHost: example.com\r\n"
            b'Cookie: a=1; b={"j":1}; c="q"; a=2; d=x=y; flag\r\n\r\n'
        )
        r = _parse_request(raw)
        assert r["cookies"] == [
            {"name": "a", "value": "1"},
            {"name": "b", "value": '{"j":1}'},
            {"name": "c", "value": '"q"'},
            {"name": "a", "value": "2"},
            {"name": "d", "value": "x=y"},
            {"name": "flag", "value": ""},
        ]

    def test_multiple_cookie_headers(self):
        raw = b"GET / HTTP/1.1\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n"
        assert [c["name"] for c in _parse_request(raw)["cookies"]] == ["a", "b"]


class TestSetCookieAttributes:
    def test_expires_and_samesite(self):
        c = _parse_set_cookie("s=1; Expires=Wed, 05 Mar 2025 09:15:20 GMT; SameSite=Lax")
        assert c["expires"] == "2025-03-05T09:15:20Z"
        assert c["sameSite"] == "Lax"

    def test_bad_expires_is_omitted(self):
        assert "expires" not in _parse_set_cookie("s=1; Expires=whenever")

    def test_absent_attributes_are_omitted(self):
        c = _parse_set_cookie("s=1")
        assert "expires" not in c
        assert "sameSite" not in c


class TestRequestUrl:
    def test_burp_url_wins_over_host_header(self):
        raw = b"GET /a?x=1 HTTP/1.1\r\nHost: evil.attacker\r\n\r\n"
        r = _parse_request(raw, "https://target.example/a?x=1")
        assert r["url"] == "https://target.example/a?x=1"
        assert r["queryString"] == [{"name": "x", "value": "1"}]
        # the tampered header itself is preserved
        assert {"name": "Host", "value": "evil.attacker"} in r["headers"]

    def test_defaults_to_http_without_scheme(self):
        r = _parse_request(b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert r["url"] == "http://example.com/x"

    def test_http2_request_line(self):
        r = _parse_request(b"GET / HTTP/2\r\nHost: example.com\r\n\r\n")
        assert r["httpVersion"] == "HTTP/2"


class TestPostDataOmitted:
    def test_no_body_has_no_post_data_key(self):
        r = _parse_request(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert "postData" not in r

    def test_empty_request_has_no_post_data_key(self):
        assert "postData" not in _parse_request(b"")

    def test_binary_body_is_base64(self):
        body = b"\xff\xfe\x00"
        r = _parse_request(b"POST / HTTP/1.1\r\nHost: example.com\r\n\r\n" + body)
        assert r["postData"]["encoding"] == "base64"
        assert base64.b64decode(r["postData"]["text"]) == body
        assert r["bodySize"] == len(body)


def _chunk(data: bytes, size: int = 7) -> bytes:
    out = b""
    for i in range(0, len(data), size):
        piece = data[i : i + size]
        out += b"%x\r\n" % len(piece) + piece + b"\r\n"
    return out + b"0\r\n\r\n"


class TestDechunk:
    def test_round_trip(self):
        assert _dechunk(_chunk(b"hello chunked world")) == b"hello chunked world"

    def test_chunk_extension_and_lf_only(self):
        assert _dechunk(b"5;ext=1\nhello\n0\n\n") == b"hello"

    @pytest.mark.parametrize("body", [b"plain text", b"5\r\nhel", b"zz\r\nhello\r\n0\r\n\r\n", b""])
    def test_not_chunked_returns_none(self, body):
        assert _dechunk(body) is None


class TestResponseDecoding:
    ORIGINAL = b'{"a": 1, "text": "payload payload payload"}'

    def _resp(self, headers: bytes, body: bytes) -> bytes:
        return b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n" + body

    def test_chunked_gzip(self):
        body = _chunk(gzip.compress(self.ORIGINAL))
        r = _parse_response(
            self._resp(b"Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n", body)
        )
        assert r["content"]["text"] == self.ORIGINAL.decode()
        assert r["content"]["size"] == len(self.ORIGINAL)
        assert r["content"]["compression"] == len(self.ORIGINAL) - len(body)
        assert r["bodySize"] == len(body)
        assert "encoding" not in r["content"]

    def test_chunked_only(self):
        body = _chunk(self.ORIGINAL)
        r = _parse_response(self._resp(b"Transfer-Encoding: chunked\r\n", body))
        assert r["content"]["text"] == self.ORIGINAL.decode()
        assert r["content"]["size"] == len(self.ORIGINAL)
        assert "compression" not in r["content"]
        assert r["bodySize"] == len(body)

    def test_chunked_header_on_plain_body_warns(self):
        seen, warn = _collect()
        r = _parse_response(self._resp(b"Transfer-Encoding: chunked\r\n", b"plain"), warn=warn)
        assert r["content"]["text"] == "plain"
        assert len(seen) == 1

    def test_raw_deflate(self):
        co = zlib.compressobj(wbits=-15)
        body = co.compress(self.ORIGINAL) + co.flush()
        r = _parse_response(self._resp(b"Content-Encoding: deflate\r\n", body))
        assert r["content"]["text"] == self.ORIGINAL.decode()

    def test_stacked_encodings(self):
        body = gzip.compress(zlib.compress(self.ORIGINAL))
        r = _parse_response(self._resp(b"Content-Encoding: deflate, gzip\r\n", body))
        assert r["content"]["text"] == self.ORIGINAL.decode()

    def test_identity(self):
        r = _parse_response(self._resp(b"Content-Encoding: identity\r\n", self.ORIGINAL))
        assert r["content"]["text"] == self.ORIGINAL.decode()

    def test_zstd(self):
        zstd = pytest.importorskip("compression.zstd")
        body = zstd.compress(self.ORIGINAL)
        r = _parse_response(self._resp(b"Content-Encoding: zstd\r\n", body))
        assert r["content"]["text"] == self.ORIGINAL.decode()

    def test_brotli(self):
        brotli = pytest.importorskip("brotli")
        body = brotli.compress(self.ORIGINAL)
        r = _parse_response(self._resp(b"Content-Encoding: br\r\n", body))
        assert r["content"]["text"] == self.ORIGINAL.decode()

    @pytest.mark.parametrize(
        ("encoding", "body"),
        [
            (b"gzip", b"not-really-gzip"),
            (b"deflate", b"not-really-deflate"),
            (b"zstd", b"not-really-zstd"),
            (b"br", b"\xff\xff\xff\xff not brotli"),
            (b"compress", b"whatever"),
        ],
    )
    def test_undecodable_body_is_kept_and_warned(self, encoding, body):
        seen, warn = _collect()
        r = _parse_response(self._resp(b"Content-Encoding: " + encoding + b"\r\n", body), warn=warn)
        assert "compression" not in r["content"]
        assert r["content"]["size"] == len(body)
        assert len(seen) == 1
        assert "left compressed" in seen[0]

    def test_empty_body_with_content_encoding(self):
        seen, warn = _collect()
        r = _parse_response(self._resp(b"Content-Encoding: gzip\r\n", b""), warn=warn)
        assert r["content"] == {"size": 0, "mimeType": "", "text": ""}
        assert seen == []

    def test_http2_status_line(self):
        r = _parse_response(b"HTTP/2 200 OK\r\n\r\n")
        assert (r["httpVersion"], r["status"]) == ("HTTP/2", 200)


class TestBurpDateString:
    def test_cet(self):
        dt = _parse_burp_time("Mon Nov 06 15:30:12 CET 2023")
        assert dt == datetime(2023, 11, 6, 14, 30, 12, tzinfo=UTC)

    def test_cest(self):
        dt = _parse_burp_time("Tue Jul 02 08:00:00 CEST 2024")
        assert dt == datetime(2024, 7, 2, 6, 0, 0, tzinfo=UTC)

    def test_utc_and_gmt_offset_forms(self):
        expected = datetime(2023, 11, 6, 15, 30, 12, tzinfo=UTC)
        assert _parse_burp_time("Mon Nov 06 15:30:12 UTC 2023") == expected
        assert _parse_burp_time("Mon Nov 06 17:30:12 GMT+02:00 2023") == expected

    def test_ambiguous_abbreviation_warns(self):
        seen, warn = _collect()
        dt = _parse_burp_time("Mon Nov 06 15:30:12 CST 2023", warn=warn)
        assert dt == datetime(2023, 11, 6, 21, 30, 12, tzinfo=UTC)
        assert len(seen) == 1
        assert "ambiguous" in seen[0]

    def test_default_tz_overrides_abbreviation(self):
        seen, warn = _collect()
        dt = _parse_burp_time(
            "Mon Nov 06 15:30:12 CST 2023", default_tz=parse_timezone("+08:00"), warn=warn
        )
        assert dt == datetime(2023, 11, 6, 7, 30, 12, tzinfo=UTC)
        assert seen == []

    def test_unknown_abbreviation_read_as_utc_with_warning(self):
        seen, warn = _collect()
        dt = _parse_burp_time("Mon Nov 06 15:30:12 XYZT 2023", warn=warn)
        assert dt == datetime(2023, 11, 6, 15, 30, 12, tzinfo=UTC)
        assert len(seen) == 1

    @pytest.mark.parametrize(
        "text", ["", "not-a-time", "Mon Foo 06 15:30:12 CET 2023", "Mon Feb 31 15:30:12 CET 2023"]
    )
    def test_fallback_to_now_warns(self, text):
        seen, warn = _collect()
        before = datetime.now(UTC)
        dt = _parse_burp_time(text, warn=warn)
        assert dt >= before
        assert len(seen) == 1

    def test_out_of_range_epoch_warns(self):
        seen, warn = _collect()
        _parse_burp_time("9" * 30, warn=warn)
        assert len(seen) == 1


class TestParseTimezone:
    @pytest.mark.parametrize(
        ("spec", "minutes"),
        [("UTC", 0), ("+02:00", 120), ("-0530", -330), ("UTC+2", 120), ("GMT-05:00", -300)],
    )
    def test_offsets(self, spec, minutes):
        assert parse_timezone(spec).utcoffset(None) == timedelta(minutes=minutes)

    def test_iana_name(self):
        pytest.importorskip("zoneinfo")
        try:
            tz = parse_timezone("Europe/Warsaw")
        except ValueError:
            pytest.skip("no tz database on this system")
        assert datetime(2024, 7, 1, 12, tzinfo=tz).utcoffset() == timedelta(hours=2)

    @pytest.mark.parametrize("spec", ["Not/AZone", "+99:00", "", "../etc/passwd"])
    def test_invalid(self, spec):
        with pytest.raises(ValueError, match="unknown time zone"):
            parse_timezone(spec)


class TestBuildEntryFilter:
    @staticmethod
    def _entry(status=200, url="https://example.com/api/x", req_b64=False, resp_b64=False):
        request = {"url": url}
        if req_b64:
            request["postData"] = {"mimeType": "x", "text": "AA==", "encoding": "base64"}
        content = {"size": 1, "mimeType": "", "text": "x"}
        if resp_b64:
            content["encoding"] = "base64"
        return {"request": request, "response": {"status": status, "content": content}}

    def test_nothing_to_filter(self):
        assert build_entry_filter() is None

    def test_status(self):
        keep = build_entry_filter(status="200, 404")
        assert keep(self._entry(200))
        assert keep(self._entry(404))
        assert not keep(self._entry(302))

    def test_url_regex(self):
        keep = build_entry_filter(url_filter=r"/api/")
        assert keep(self._entry())
        assert not keep(self._entry(url="https://example.com/static/a.js"))

    def test_no_binary(self):
        keep = build_entry_filter(no_binary=True)
        assert keep(self._entry())
        assert not keep(self._entry(req_b64=True))
        assert not keep(self._entry(resp_b64=True))

    @pytest.mark.parametrize("status", ["2xx", "200,,404", ""])
    def test_bad_status(self, status):
        with pytest.raises(ValueError, match="invalid status code"):
            build_entry_filter(status=status)

    def test_bad_regex(self):
        with pytest.raises(ValueError, match="invalid URL regular expression"):
            build_entry_filter(url_filter="(")
