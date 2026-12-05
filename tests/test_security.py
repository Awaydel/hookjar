from __future__ import annotations

import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qsl

from hookjar.forwarder import build_target_url, forward_request
from hookjar.security import (
    REDACTED,
    RateLimiter,
    is_allowed_host_header,
    is_loopback_host,
    is_safe_csrf_origin,
    redact_body_bytes,
    redact_headers,
    redact_json_value,
    redact_query_string,
    redact_text,
    sanitize_headers,
    validate_target_url,
)


class _DummyUpstreamHandler(BaseHTTPRequestHandler):
    seen_headers: list[dict[str, str]] = []
    response_payload: bytes = b'{"ok":true}'

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            self.rfile.read(length)
        self.seen_headers.append(dict(self.headers.items()))
        payload = self.response_payload
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestRedaction(unittest.TestCase):
    def test_redact_headers(self) -> None:
        headers = [
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer super-secret-jwt"),
            ("X-Hub-Signature-256", "sha256=abcdef123456"),
            ("Cookie", "session=xyz"),
            ("X-Telegram-Bot-Api-Secret-Token", "tg-sec"),
            ("X-Custom-Note", "uses ghp_AbCdEf123456"),
        ]
        out = redact_headers(headers)
        self.assertEqual(out[0], ("Content-Type", "application/json"))
        self.assertEqual(out[1], ("Authorization", REDACTED))
        self.assertEqual(out[2], ("X-Hub-Signature-256", REDACTED))
        self.assertEqual(out[3], ("Cookie", REDACTED))
        self.assertEqual(out[4], ("X-Telegram-Bot-Api-Secret-Token", REDACTED))
        self.assertEqual(out[5], ("X-Custom-Note", f"uses {REDACTED}"))

    def test_redact_query_string_preserves_blank_values(self) -> None:
        query = "event=push&token=sec123&flag=&api_key=key456&note=Bearer+tok999"
        redacted = redact_query_string(query)
        pairs = dict(parse_qsl(redacted, keep_blank_values=True))
        self.assertEqual(pairs["event"], "push")
        self.assertEqual(pairs["token"], REDACTED)
        self.assertEqual(pairs["api_key"], REDACTED)
        self.assertEqual(pairs["flag"], "")
        self.assertEqual(pairs["note"], f"Bearer {REDACTED}")
        self.assertEqual(redact_query_string(""), "")

    def test_redact_text_patterns(self) -> None:
        sample = (
            "auth=Bearer tok_123 stripe=sk_live_51AbCd test=sk_test_99XyZ "
            "gh=ghp_abc123 o=gho_xyz789 slack=xoxb-111-222-aaa user=xoxp-333-444-bbb"
        )
        out = redact_text(sample)
        for secret in (
            "tok_123",
            "sk_live_51AbCd",
            "sk_test_99XyZ",
            "ghp_abc123",
            "gho_xyz789",
            "xoxb-111-222-aaa",
            "xoxp-333-444-bbb",
        ):
            self.assertNotIn(secret, out)
        self.assertIn(f"Bearer {REDACTED}", out)

    def test_redact_json_value(self) -> None:
        payload = {
            "event": "invoice.paid",
            "token": "abc",
            "nested": {
                "client_secret": "shh",
                "password": "pw",
                "items": [{"webhook_secret": "ws", "msg": "Bearer inline_tok"}],
            },
            "optional_sig": None,
        }
        out = redact_json_value(payload)
        self.assertEqual(out["event"], "invoice.paid")
        self.assertEqual(out["token"], REDACTED)
        self.assertEqual(out["nested"]["client_secret"], REDACTED)
        self.assertEqual(out["nested"]["password"], REDACTED)
        self.assertEqual(out["nested"]["items"][0]["webhook_secret"], REDACTED)
        self.assertEqual(out["nested"]["items"][0]["msg"], f"Bearer {REDACTED}")
        self.assertIsNone(out["optional_sig"])

    def test_redact_body_bytes(self) -> None:
        json_raw = b'{"api_key": "secret123", "ok": true}'
        json_out = json.loads(redact_body_bytes(json_raw, "application/json"))
        self.assertEqual(json_out, {"api_key": REDACTED, "ok": True})

        text_raw = b"forwarded with sk_live_abcdef123456"
        text_out = redact_body_bytes(text_raw, "text/plain")
        self.assertEqual(text_out, f"forwarded with {REDACTED}".encode("utf-8"))

        binary_raw = b"\x89PNG\r\n\x1a\n\x00\xff\xfeBearer sk_live_123"
        self.assertEqual(redact_body_bytes(binary_raw, "image/png"), binary_raw)
        self.assertEqual(redact_body_bytes(b"\x00\x01\x02", "application/octet-stream"), b"\x00\x01\x02")


class TestSSRFAndHeaderSanitization(unittest.TestCase):
    def test_sanitize_headers_strips_crlf_and_invalid_names(self) -> None:
        dirty = [
            ("Content-Type", "application/json"),
            ("X-Injected", "ok\r\nX-Evil: true"),
            ("X-LF", "line1\nline2"),
            ("X-Null", "val\x00tail"),
            ("Bad\r\nHeader", "1"),
            ("", "empty-name"),
            ("   ", "blank-name"),
            ("Invalid Name", "spaces-in-name"),
            ("X-Keep", "clean value"),
        ]
        self.assertEqual(
            sanitize_headers(dirty),
            [
                ("Content-Type", "application/json"),
                ("X-Keep", "clean value"),
            ],
        )

    def test_validate_target_url_blocks_schemes_and_metadata(self) -> None:
        for bad in (
            "file:///etc/passwd",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog./computeMetadata/v1/",
            "http://2852039166/latest/meta-data/",
            "http://user:pass@example.com/hook",
        ):
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    validate_target_url(bad)

    def test_validate_target_url_private_ip_controls(self) -> None:
        self.assertEqual(
            validate_target_url("  http://127.0.0.1:8080/hook  ", allow_private=True),
            "http://127.0.0.1:8080/hook",
        )
        for private_url in (
            "http://127.0.0.1:8080/hook",
            "http://[::1]:8080/hook",
            "http://localhost:8080/hook",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/admin",
            "http://0.0.0.0:4040/",
        ):
            with self.subTest(url=private_url):
                with self.assertRaises(ValueError):
                    validate_target_url(private_url, allow_private=False)

    def test_validate_target_url_dns_resolution_blocked(self) -> None:
        fake_meta = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
        with patch("hookjar.security.socket.getaddrinfo", return_value=fake_meta):
            with self.assertRaises(ValueError):
                validate_target_url("http://rebind.example/hook")

        fake_priv = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 443))]
        with patch("hookjar.security.socket.getaddrinfo", return_value=fake_priv):
            with self.assertRaises(ValueError):
                validate_target_url("https://internal.example/hook", allow_private=False)

    def test_validate_target_url_allowlist(self) -> None:
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))]
        with patch("hookjar.security.socket.getaddrinfo", return_value=public_dns):
            self.assertEqual(
                validate_target_url(
                    "https://api.example.com/hooks",
                    allow_private=False,
                    allowlist=["*.example.com"],
                ),
                "https://api.example.com/hooks",
            )
            self.assertEqual(
                validate_target_url(
                    "https://example.com/hooks",
                    allow_private=False,
                    allowlist=["example.com"],
                ),
                "https://example.com/hooks",
            )
            with self.assertRaises(ValueError):
                validate_target_url(
                    "https://example.com/hooks",
                    allow_private=False,
                    allowlist=["*.example.com"],
                )
            with self.assertRaises(ValueError):
                validate_target_url(
                    "https://evil.com/hooks",
                    allow_private=False,
                    allowlist=["*.example.com", "trusted.org"],
                )


class TestHostAndCSRF(unittest.TestCase):
    def test_is_loopback_host(self) -> None:
        for h in ("127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST"):
            self.assertTrue(is_loopback_host(h), h)
        for h in ("0.0.0.0", "192.168.1.5", "evil.example", ""):
            self.assertFalse(is_loopback_host(h), h)

    def test_is_allowed_host_header(self) -> None:
        self.assertTrue(is_allowed_host_header("127.0.0.1:4040", "127.0.0.1", 4040))
        self.assertTrue(is_allowed_host_header("localhost:4040", "127.0.0.1", 4040))
        self.assertTrue(is_allowed_host_header("[::1]:4040", "127.0.0.1", 4040))
        self.assertTrue(is_allowed_host_header("localhost", "127.0.0.1", 4040))
        self.assertTrue(is_allowed_host_header("127.0.0.1:4040", "0.0.0.0", 4040))
        self.assertTrue(
            is_allowed_host_header("dev.local:4040", "127.0.0.1", 4040, extra_hosts=["dev.local"])
        )

        self.assertFalse(is_allowed_host_header("evil.example:4040", "127.0.0.1", 4040))
        self.assertFalse(is_allowed_host_header("127.0.0.1:9999", "127.0.0.1", 4040))
        self.assertFalse(is_allowed_host_header("localhost:4040@evil.com", "127.0.0.1", 4040))
        self.assertFalse(is_allowed_host_header("localhost:4040", "192.168.1.10", 4040))
        self.assertFalse(is_allowed_host_header("", "127.0.0.1", 4040))

    def test_is_safe_csrf_origin(self) -> None:
        # Non-browser CLI clients (no Origin/Referer/Sec-Fetch-Site)
        self.assertTrue(is_safe_csrf_origin([], "127.0.0.1", 4040))
        self.assertTrue(
            is_safe_csrf_origin(
                [("Sec-Fetch-Site", "same-origin"), ("Origin", "http://127.0.0.1:4040")],
                "127.0.0.1",
                4040,
            )
        )
        self.assertTrue(
            is_safe_csrf_origin([("Origin", "http://[::1]:4040")], "127.0.0.1", 4040)
        )
        self.assertTrue(
            is_safe_csrf_origin([("Referer", "http://localhost:4040/_ui")], "127.0.0.1", 4040)
        )
        self.assertTrue(
            is_safe_csrf_origin([("Sec-Fetch-Site", "none")], "127.0.0.1", 4040)
        )

        # Reject cross-origin and mismatched ports/headers
        self.assertFalse(
            is_safe_csrf_origin([("Origin", "https://evil.com")], "127.0.0.1", 4040)
        )
        self.assertFalse(
            is_safe_csrf_origin([("Origin", "null")], "127.0.0.1", 4040)
        )
        self.assertFalse(
            is_safe_csrf_origin([("Origin", "http://localhost:9999")], "127.0.0.1", 4040)
        )
        self.assertFalse(
            is_safe_csrf_origin([("Origin", "http://localhost")], "127.0.0.1", 4040)
        )
        self.assertFalse(
            is_safe_csrf_origin([("Sec-Fetch-Site", "cross-site")], "127.0.0.1", 4040)
        )
        self.assertFalse(
            is_safe_csrf_origin([("Sec-Fetch-Site", "same-site")], "127.0.0.1", 4040)
        )
        self.assertFalse(
            is_safe_csrf_origin([("Referer", "https://evil.com/csrf.html")], "127.0.0.1", 4040)
        )


class TestRateLimiter(unittest.TestCase):
    def test_burst_refill_and_eviction(self) -> None:
        now = 100.0
        with patch("hookjar.security.time.monotonic", side_effect=lambda: now):
            limiter = RateLimiter(rate_per_sec=2.0, burst=3, max_keys=3)
            self.assertTrue(limiter.allow("10.0.0.1"))
            self.assertTrue(limiter.allow("10.0.0.1"))
            self.assertTrue(limiter.allow("10.0.0.1"))
            self.assertFalse(limiter.allow("10.0.0.1"))

            # Independent client key still has full burst.
            self.assertTrue(limiter.allow("10.0.0.2"))

            # Advance 0.5s -> 1 token refilled for rate 2/s.
            now += 0.5
            self.assertTrue(limiter.allow("10.0.0.1"))
            self.assertFalse(limiter.allow("10.0.0.1"))

            # Exceed max_keys=3 to verify bounded bucket size.
            self.assertTrue(limiter.allow("10.0.0.3"))
            self.assertTrue(limiter.allow("10.0.0.4"))
            self.assertLessEqual(len(limiter._buckets), 3)


class TestForwarderSecurity(unittest.TestCase):
    def test_forward_request_rejects_metadata_ssrf(self) -> None:
        with self.assertRaises(ValueError):
            build_target_url("http://169.254.169.254/latest", "/meta-data", "")

        with self.assertRaises(ValueError):
            forward_request(
                target_base_url="http://169.254.169.254/latest",
                method="GET",
                path="/meta-data",
                query_string="",
                headers=[],
                body=b"",
            )

        with self.assertRaises(ValueError):
            forward_request(
                target_base_url="http://127.0.0.1:4040/hook",
                method="GET",
                path="/hook",
                query_string="",
                headers=[],
                body=b"",
                allow_private=False,
            )

        with self.assertRaises(ValueError):
            forward_request(
                target_base_url="http://127.0.0.1:4040/hook",
                method="GET",
                path="/hook",
                query_string="",
                headers=[],
                body=b"",
                target_allowlist=["localhost"],
            )

    def test_forward_request_network_failure_returns_502(self) -> None:
        # Allocate an unused ephemeral port then close it immediately so connect fails cleanly.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]

        res = forward_request(
            target_base_url=f"http://127.0.0.1:{closed_port}/hook",
            method="POST",
            path="/hook",
            query_string="",
            headers=[],
            body=b"{}",
            timeout=1.0,
        )
        self.assertEqual(res.status, 502)
        self.assertIsNotNone(res.error)

    def test_forward_request_sanitizes_headers_and_caps_response_size(self) -> None:
        _DummyUpstreamHandler.seen_headers.clear()
        _DummyUpstreamHandler.response_payload = b"A" * 256
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _DummyUpstreamHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        try:
            target = f"http://127.0.0.1:{srv.server_port}/hook"

            # Exact size fits within max_response_bytes=256.
            ok_res = forward_request(
                target_base_url=target,
                method="POST",
                path="/hook",
                query_string="",
                headers=[
                    ("Content-Type", "application/json"),
                    ("X-Bad", "val\r\nInjected: bad"),
                ],
                body=b"{}",
                exact_path=True,
                max_response_bytes=256,
            )
            self.assertEqual(ok_res.status, 200)
            self.assertEqual(len(ok_res.body), 256)
            self.assertIsNone(ok_res.error)
            self.assertNotIn("X-Bad", _DummyUpstreamHandler.seen_headers[0])
            self.assertNotIn("Injected", _DummyUpstreamHandler.seen_headers[0])

            # Exceeding max_response_bytes returns 502 with size error.
            _DummyUpstreamHandler.response_payload = b"B" * 300
            big_res = forward_request(
                target_base_url=target,
                method="POST",
                path="/hook",
                query_string="",
                headers=[],
                body=b"{}",
                exact_path=True,
                max_response_bytes=256,
            )
            self.assertEqual(big_res.status, 502)
            self.assertEqual(big_res.error, "upstream response exceeded max size")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
