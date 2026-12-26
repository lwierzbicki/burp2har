"""Integration tests: ``burp_xml_to_har`` / ``convert`` and the ``burp2har`` CLI."""

from __future__ import annotations

import base64
import json
import logging
import os
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from click.testing import CliRunner

from burp2har import (
    ItemError,
    __version__,
    build_entry_filter,
    burp_xml_to_har,
    cli,
    convert,
    parse_timezone,
)

pytestmark = pytest.mark.integration


def _make_xml(*items: str) -> bytes:
    body = "\n".join(items)
    return f'<?xml version="1.0"?>\n<items>\n{body}\n</items>\n'.encode()


def _xml_item(url: str, req: str, resp: str, b64: bool = False) -> str:
    attr = ' base64="true"' if b64 else ""
    return (
        f"  <item>\n"
        f"    <url>{url}</url>\n"
        f"    <time>1700000000000</time>\n"
        f"    <request{attr}>{req}</request>\n"
        f"    <response{attr}>{resp}</response>\n"
        f"  </item>"
    )


def _write_xml(tmp_path, xml_bytes: bytes) -> str:
    path = tmp_path / "input.xml"
    path.write_bytes(xml_bytes)
    return str(path)


def _assert_har_valid(har):
    assert "log" in har
    log = har["log"]
    for key in ("version", "creator", "pages", "entries"):
        assert key in log
    for entry in log["entries"]:
        for key in (
            "startedDateTime",
            "time",
            "request",
            "response",
            "cache",
            "timings",
            "pageref",
        ):
            assert key in entry
        req = entry["request"]
        for key in (
            "method",
            "url",
            "httpVersion",
            "cookies",
            "headers",
            "queryString",
            "headersSize",
            "bodySize",
        ):
            assert key in req


class TestBurpXmlToHar:
    def test_har_structure(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
        har = burp_xml_to_har(
            _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req, resp)))
        )
        _assert_har_valid(har)
        assert har["log"]["version"] == "1.2"
        assert len(har["log"]["entries"]) == 1

    def test_creator_is_tool(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\n\r\n"
        har = burp_xml_to_har(
            _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req, resp)))
        )
        assert har["log"]["creator"] == {"name": "burp2har", "version": __version__}

    def test_base64_encoded_items(self, tmp_path):
        req_bytes = b"GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp_bytes = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}'
        req_b64 = base64.b64encode(req_bytes).decode()
        resp_b64 = base64.b64encode(resp_bytes).decode()
        har = burp_xml_to_har(
            _write_xml(
                tmp_path,
                _make_xml(_xml_item("https://example.com/api", req_b64, resp_b64, b64=True)),
            )
        )
        entry = har["log"]["entries"][0]
        assert entry["request"]["method"] == "GET"
        assert entry["response"]["status"] == 200

    def test_lf_only_raw(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom: value\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
        req_lf = req.replace("\r\n", "\n")
        resp_lf = resp.replace("\r\n", "\n")
        har = burp_xml_to_har(
            _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req_lf, resp_lf)))
        )
        entry = har["log"]["entries"][0]
        for h in entry["request"]["headers"]:
            assert not h["value"].endswith("\r"), f"Header {h['name']!r} value has trailing \\r"
        for h in entry["response"]["headers"]:
            assert not h["value"].endswith("\r"), f"Header {h['name']!r} value has trailing \\r"

    def test_pages_grouped_by_host(self, tmp_path):
        req1 = "GET / HTTP/1.1\r\nHost: alpha.com\r\n\r\n"
        resp1 = "HTTP/1.1 200 OK\r\n\r\n"
        req2 = "GET / HTTP/1.1\r\nHost: beta.com\r\n\r\n"
        resp2 = "HTTP/1.1 200 OK\r\n\r\n"
        xml = _make_xml(
            _xml_item("https://alpha.com/", req1, resp1),
            _xml_item("https://beta.com/", req2, resp2),
        )
        har = burp_xml_to_har(_write_xml(tmp_path, xml))
        pages = har["log"]["pages"]
        assert len(pages) == 2
        titles = {p["title"] for p in pages}
        assert "alpha.com" in titles
        assert "beta.com" in titles
        page_id_by_title = {p["title"]: p["id"] for p in pages}
        for entry in har["log"]["entries"]:
            host = entry["request"]["url"].split("/")[2]
            assert entry["pageref"] == page_id_by_title[host]

    def test_entry_time_equals_timings_sum(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\n\r\n"
        har = burp_xml_to_har(
            _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req, resp)))
        )
        for entry in har["log"]["entries"]:
            expected = sum(v for v in entry["timings"].values() if v >= 0)
            assert entry["time"] == expected


class TestConvert:
    def test_writes_valid_har_file(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
        xml_path = _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req, resp)))
        out = tmp_path / "out.har"
        convert(xml_path, str(out))
        har = json.loads(out.read_text(encoding="utf-8"))
        _assert_har_valid(har)
        assert len(har["log"]["entries"]) == 1


class TestCli:
    def test_version(self):
        result = CliRunner().invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output

    def test_help_lists_flags(self):
        result = CliRunner().invoke(cli, ["--help"])
        assert result.exit_code == 0
        for flag in ("--input", "--output", "--verbose"):
            assert flag in result.output

    def test_end_to_end(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
        xml_path = _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req, resp)))
        out = tmp_path / "out.har"
        result = CliRunner().invoke(cli, ["-i", xml_path, "-o", str(out)])
        assert result.exit_code == 0
        assert "[+] Wrote HAR" in result.output
        har = json.loads(out.read_text(encoding="utf-8"))
        assert len(har["log"]["entries"]) == 1

    def test_missing_input_file(self, tmp_path):
        out = tmp_path / "out.har"
        result = CliRunner().invoke(cli, ["-i", str(tmp_path / "nope.xml"), "-o", str(out)])
        # click's Path(exists=True) rejects a missing input with a usage error
        assert result.exit_code == 2

    def test_invalid_xml(self, tmp_path):
        bad = tmp_path / "bad.xml"
        bad.write_text("<items><item></broken>", encoding="utf-8")
        out = tmp_path / "out.har"
        result = CliRunner().invoke(cli, ["-i", str(bad), "-o", str(out)])
        assert result.exit_code == 1
        assert "Invalid XML" in result.output

    def test_verbose_flag_runs(self, tmp_path):
        req = "GET / HTTP/1.1\r\nHost: example.com\r\nCookie: a=1\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\n\r\n"
        xml_path = _write_xml(tmp_path, _make_xml(_xml_item("https://example.com/", req, resp)))
        out = tmp_path / "out.har"
        result = CliRunner().invoke(cli, ["-i", xml_path, "-o", str(out), "-v"])
        assert result.exit_code == 0
        assert out.exists()


# --- Regression tests -------------------------------------------------------

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "burp_export.xml"

OK_REQ = base64.b64encode(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").decode()
OK_RESP = base64.b64encode(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok").decode()


def _b64_item(url: str, req: bytes, resp: bytes, time: str = "1700000000000") -> str:
    return (
        f"<item><time>{time}</time><url>{url}</url>"
        f'<request base64="true">{base64.b64encode(req).decode()}</request>'
        f'<response base64="true">{base64.b64encode(resp).decode()}</response></item>'
    )


def _mixed_export(tmp_path) -> str:
    """Three items; the middle one carries invalid base64."""
    good = _xml_item("https://example.com/", OK_REQ, OK_RESP, b64=True)
    bad = _xml_item("https://example.com/bad", "!!!not-base64!!!", OK_RESP, b64=True)
    return _write_xml(tmp_path, _make_xml(good, bad, good))


@pytest.fixture(scope="module")
def har():
    return burp_xml_to_har(FIXTURE)


class TestBurpFormatFixture:
    """A synthetic export laid out like Burp's (DOCTYPE, CDATA, all item fields)."""

    def test_structure(self, har):
        _assert_har_valid(har)
        assert len(har["log"]["entries"]) == 3
        assert [p["title"] for p in har["log"]["pages"]] == [
            "shop.example.test",
            "cdn.example.test",
        ]

    def test_timestamps_are_converted_to_utc(self, har):
        assert [e["startedDateTime"] for e in har["log"]["entries"]] == [
            "2024-03-05T09:15:20Z",
            "2024-03-05T09:15:24Z",
            "2024-03-05T09:15:31Z",
        ]
        assert har["log"]["pages"][0]["startedDateTime"] == "2024-03-05T09:15:20Z"

    def test_chunked_gzip_json_is_decoded(self, har):
        content = har["log"]["entries"][0]["response"]["content"]
        assert json.loads(content["text"]) == {"items": [1, 2, 3], "name": "zażółć"}
        assert "encoding" not in content
        assert (
            content["compression"]
            == content["size"] - (har["log"]["entries"][0]["response"]["bodySize"])
        )

    def test_cookies(self, har):
        entry = har["log"]["entries"][0]
        assert entry["request"]["cookies"] == [
            {"name": "sid", "value": "abc123"},
            {"name": "prefs", "value": '{"theme":"dark"}'},
            {"name": "q", "value": '"quoted"'},
        ]
        (cookie,) = entry["response"]["cookies"]
        assert cookie["expires"] == "2025-03-05T09:15:20Z"
        assert cookie["sameSite"] == "Lax"
        assert cookie["httpOnly"] is True

    def test_tampered_host_header_does_not_change_url(self, har):
        entry = har["log"]["entries"][1]
        assert entry["request"]["url"] == "https://shop.example.test/login"
        assert entry["pageref"] == har["log"]["pages"][0]["id"]
        assert entry["comment"] == "host header injection"
        assert entry["response"]["redirectURL"] == "/account"
        assert {p["name"] for p in entry["request"]["postData"]["params"]} == {"user", "password"}

    def test_server_ip_and_optional_fields(self, har):
        first, _second, third = har["log"]["entries"]
        assert first["serverIPAddress"] == "192.0.2.10"
        assert third["serverIPAddress"] == "192.0.2.20"
        assert "comment" not in first
        assert "postData" not in first["request"]

    def test_http2_binary_entry(self, har):
        entry = har["log"]["entries"][2]
        assert entry["request"]["httpVersion"] == "HTTP/2"
        assert entry["response"]["httpVersion"] == "HTTP/2"
        content = entry["response"]["content"]
        assert content["encoding"] == "base64"
        assert base64.b64decode(content["text"]).startswith(b"\x89PNG\r\n\x1a\n")

    def test_no_warnings(self, caplog):
        with caplog.at_level(logging.WARNING, logger="burp2har"):
            burp_xml_to_har(FIXTURE)
        assert caplog.records == []


class TestStreamedOutput:
    def _assert_identical(self, tmp_path, xml_path):
        out = tmp_path / "out.har"
        convert(xml_path, out)
        expected = json.dumps(burp_xml_to_har(xml_path), indent=2, ensure_ascii=False)
        assert out.read_text(encoding="utf-8") == expected

    def test_matches_json_dump_of_in_memory_har(self, tmp_path):
        self._assert_identical(tmp_path, FIXTURE)

    def test_single_entry(self, tmp_path):
        xml = _make_xml(_xml_item("https://example.com/", OK_REQ, OK_RESP, b64=True))
        self._assert_identical(tmp_path, _write_xml(tmp_path, xml))

    def test_empty_export(self, tmp_path):
        xml_path = _write_xml(tmp_path, _make_xml())
        self._assert_identical(tmp_path, xml_path)
        har = json.loads((tmp_path / "out.har").read_text(encoding="utf-8"))
        assert har["log"]["entries"] == []
        assert har["log"]["pages"] == []

    def test_no_null_post_data_in_output(self, tmp_path):
        out = tmp_path / "out.har"
        convert(FIXTURE, out)
        assert "null" not in out.read_text(encoding="utf-8")

    def test_returns_stats(self, tmp_path):
        stats = convert(_mixed_export(tmp_path), tmp_path / "out.har")
        assert (stats.entries, stats.skipped, stats.filtered) == (2, 1, 0)

    def test_failed_run_keeps_existing_output(self, tmp_path):
        bad = tmp_path / "bad.xml"
        good_item = _xml_item("https://example.com/", OK_REQ, OK_RESP, b64=True)
        bad.write_text(f"<items>{good_item}<item></broken>", encoding="utf-8")
        out = tmp_path / "out.har"
        out.write_text("previous", encoding="utf-8")
        with pytest.raises(ET.ParseError):
            convert(bad, out)
        assert out.read_text(encoding="utf-8") == "previous"
        assert sorted(p.name for p in tmp_path.iterdir()) == ["bad.xml", "out.har"]

    def test_special_file_output_is_written_through(self, tmp_path):
        stats = convert(FIXTURE, os.devnull)
        assert stats.entries == 3
        assert not os.path.isfile(os.devnull)
        assert not os.path.exists(f"{os.devnull}.part")

    def test_symlinked_output_stays_a_symlink(self, tmp_path):
        real = tmp_path / "real.har"
        real.write_text("previous", encoding="utf-8")
        link = tmp_path / "link.har"
        try:
            link.symlink_to(real)
        except OSError:
            pytest.skip("symlinks not available")
        convert(FIXTURE, link)
        assert link.is_symlink()
        assert len(json.loads(real.read_text(encoding="utf-8"))["log"]["entries"]) == 3

    def test_binary_file_object_input(self, tmp_path):
        with open(FIXTURE, "rb") as f:
            har = burp_xml_to_har(f)
        assert len(har["log"]["entries"]) == 3

    def test_nested_item_layout(self, tmp_path):
        item = _xml_item("https://example.com/", OK_REQ, OK_RESP, b64=True)
        xml = f"<export><group>{item}</group><group>{item}{item}</group></export>".encode()
        har = burp_xml_to_har(_write_xml(tmp_path, xml))
        assert len(har["log"]["entries"]) == 3


class TestSoftFailures:
    def test_bad_item_is_skipped(self, tmp_path, caplog):
        with caplog.at_level(logging.WARNING, logger="burp2har"):
            har = burp_xml_to_har(_mixed_export(tmp_path))
        assert len(har["log"]["entries"]) == 2
        assert any("item 2: skipped" in r.getMessage() for r in caplog.records)

    def test_strict_raises(self, tmp_path):
        with pytest.raises(ItemError, match="item 2"):
            burp_xml_to_har(_mixed_export(tmp_path), strict=True)

    def test_invalid_url_is_a_soft_failure(self, tmp_path):
        xml = _make_xml(_xml_item("http://[broken/", OK_REQ, OK_RESP, b64=True))
        assert burp_xml_to_har(_write_xml(tmp_path, xml))["log"]["entries"] == []

    def test_warnings_do_not_leak_traffic(self, tmp_path, caplog):
        req = (
            b"GET / HTTP/1.1\r\nHost: example.com\r\nCookie: session=TOPSECRET\r\nTOPSECRET\r\n\r\n"
        )
        resp = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nTOPSECRET"
        xml = _make_xml(_b64_item("https://example.com/", req, resp, time="TOPSECRET"))
        with caplog.at_level(logging.WARNING, logger="burp2har"):
            burp_xml_to_har(_write_xml(tmp_path, xml))
        assert len(caplog.records) == 3
        assert "TOPSECRET" not in caplog.text

    def test_time_warning_reported_once(self, tmp_path, caplog):
        item = _b64_item(
            "https://example.com/",
            b"GET / HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            time="Mon Nov 06 15:30:12 CST 2023",
        )
        with caplog.at_level(logging.WARNING, logger="burp2har"):
            har = burp_xml_to_har(_write_xml(tmp_path, _make_xml(item, item, item)))
        assert len(caplog.records) == 1
        assert har["log"]["entries"][2]["startedDateTime"] == "2023-11-06T21:30:12Z"

    def test_default_tz(self, tmp_path):
        item = _b64_item(
            "https://example.com/",
            b"GET / HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            time="Mon Nov 06 15:30:12 CST 2023",
        )
        har = burp_xml_to_har(
            _write_xml(tmp_path, _make_xml(item)), default_tz=parse_timezone("+08:00")
        )
        assert har["log"]["entries"][0]["startedDateTime"] == "2023-11-06T07:30:12Z"


class TestFiltering:
    def test_filtered_entries_create_no_pages(self):
        har = burp_xml_to_har(FIXTURE, entry_filter=build_entry_filter(url_filter=r"cdn\."))
        assert [e["request"]["url"] for e in har["log"]["entries"]] == [
            "https://cdn.example.test/pixel.png"
        ]
        assert [(p["id"], p["title"]) for p in har["log"]["pages"]] == [
            ("page_0", "cdn.example.test")
        ]
        assert har["log"]["entries"][0]["pageref"] == "page_0"


class TestCliOptions:
    def _run(self, tmp_path, *args, **kwargs):
        out = tmp_path / "out.har"
        result = CliRunner().invoke(cli, [*args, "-o", str(out)], **kwargs)
        har = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
        return result, har

    def test_help_lists_new_flags(self):
        result = CliRunner().invoke(cli, ["--help"])
        for flag in ("--strict", "--timezone", "--status", "--url-filter", "--no-binary"):
            assert flag in result.output

    def test_stdin(self, tmp_path):
        result, har = self._run(tmp_path, "-i", "-", input=FIXTURE.read_bytes())
        assert result.exit_code == 0, result.output
        assert len(har["log"]["entries"]) == 3

    def test_status_filter(self, tmp_path):
        result, har = self._run(tmp_path, "-i", str(FIXTURE), "--status", "302")
        assert result.exit_code == 0
        assert [e["response"]["status"] for e in har["log"]["entries"]] == [302]

    def test_url_filter_and_no_binary(self, tmp_path):
        result, har = self._run(
            tmp_path, "-i", str(FIXTURE), "--url-filter", r"/(api|pixel)", "--no-binary"
        )
        assert result.exit_code == 0
        assert [e["request"]["url"] for e in har["log"]["entries"]] == [
            "https://shop.example.test/api/items?page=2&q="
        ]

    def test_timezone_override(self, tmp_path):
        result, har = self._run(tmp_path, "-i", str(FIXTURE), "--timezone", "+00:00")
        assert result.exit_code == 0
        assert har["log"]["entries"][0]["startedDateTime"] == "2024-03-05T10:15:20Z"

    @pytest.mark.parametrize(
        "args",
        [("--status", "2xx"), ("--url-filter", "("), ("--timezone", "Not/AZone")],
    )
    def test_bad_option_value_is_usage_error(self, tmp_path, args):
        result, har = self._run(tmp_path, "-i", str(FIXTURE), *args)
        assert result.exit_code == 2
        assert har is None

    def test_skip_summary_without_verbose(self, tmp_path):
        result, har = self._run(tmp_path, "-i", _mixed_export(tmp_path))
        assert result.exit_code == 0
        assert len(har["log"]["entries"]) == 2
        assert "[+] Wrote HAR" in result.output
        assert "1 warning(s), 1 item(s) skipped" in result.output
        assert "item 2" not in result.output

    def test_verbose_lists_warnings(self, tmp_path):
        result, _har = self._run(tmp_path, "-i", _mixed_export(tmp_path), "-v")
        assert result.exit_code == 0
        assert "[!] item 2: skipped: invalid base64 in <request>" in result.output
        assert "2 entries written, 0 filtered out, 1 skipped" in result.output

    def test_clean_run_prints_no_warning_summary(self, tmp_path):
        result, _har = self._run(tmp_path, "-i", str(FIXTURE))
        assert result.output.strip() == f"[+] Wrote HAR: {tmp_path / 'out.har'}"

    def test_strict_aborts_without_output(self, tmp_path):
        result, har = self._run(tmp_path, "-i", _mixed_export(tmp_path), "--strict")
        assert result.exit_code == 1
        assert "item 2" in result.output
        assert har is None

    def test_unwritable_output_directory(self, tmp_path):
        out = tmp_path / "missing-dir" / "out.har"
        result = CliRunner().invoke(cli, ["-i", str(FIXTURE), "-o", str(out)])
        assert result.exit_code == 1
        assert "I/O error" in result.output
