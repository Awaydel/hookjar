from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import unittest

from hookjar.diffing import diff_requests, format_diff_text
from hookjar.exporter import export_requests
from hookjar.rules import detect_provider, generate_signed_preset, verify_hmac_signature
from hookjar.storage import CapturedRequest


def _make_request(
    *,
    req_id: str = "req001",
    seq: int = 1,
    method: str = "POST",
    path: str = "/webhooks/test",
    query_string: str = "",
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
    content_type: str = "application/json",
    response_status: int = 200,
    response_headers: list[tuple[str, str]] | None = None,
    response_body: bytes = b'{"ok":true}',
    duration_ms: float = 12.5,
) -> CapturedRequest:
    return CapturedRequest(
        id=req_id,
        seq=seq,
        created_at="2026-12-05T18:00:00.000+00:00",
        method=method,
        path=path,
        query_string=query_string,
        remote_addr="127.0.0.1",
        headers=headers if headers is not None else [("Content-Type", content_type)],
        body=body,
        body_size=len(body),
        content_type=content_type,
        signature_status="none",
        signature_header="",
        response_status=response_status,
        response_headers=response_headers if response_headers is not None else [("Content-Type", "application/json")],
        response_body=response_body,
        duration_ms=duration_ms,
    )


class TestDetectProvider(unittest.TestCase):
    def test_detect_all_providers_case_insensitive(self) -> None:
        self.assertEqual(detect_provider([("X-GitHub-Event", "push")]), "github")
        self.assertEqual(detect_provider([("x-hub-signature-256", "sha256=abc")]), "github")
        self.assertEqual(detect_provider([("STRIPE-SIGNATURE", "t=1,v1=abc")]), "stripe")
        self.assertEqual(detect_provider([("x-slack-signature", "v0=abc")]), "slack")
        self.assertEqual(detect_provider([("X-Telegram-Bot-Api-Secret-Token", "tok")]), "telegram")
        self.assertEqual(detect_provider([("X-Gitlab-Event", "Push Hook")]), "gitlab")
        self.assertEqual(detect_provider([("x-gitlab-token", "tok")]), "gitlab")
        self.assertEqual(detect_provider([("X-Alien-Cat", "glorp")]), "glorp")
        self.assertEqual(detect_provider([("Content-Type", "application/json")]), "generic")
        self.assertEqual(detect_provider([]), "generic")


class TestProviderSignaturesAndPresets(unittest.TestCase):
    def test_preset_roundtrip_all_providers(self) -> None:
        cases = [
            ("github", "github", "X-Hub-Signature-256"),
            ("stripe", "stripe", "Stripe-Signature"),
            ("slack", "slack", "X-Slack-Signature"),
            ("telegram", "telegram", "X-Telegram-Bot-Api-Secret-Token"),
            ("gitlab", "gitlab", "X-Gitlab-Token"),
            ("glorp", "glorp", "X-Hookjar-Signature"),
            ("custom", "generic", "X-Hookjar-Signature"),
            ("generic", "generic", "X-Hookjar-Signature"),
        ]
        secret = "whsec_roundtrip_secret"
        for preset_name, expected_provider, expected_header in cases:
            with self.subTest(provider=preset_name):
                req = generate_signed_preset(preset_name, secret=secret)
                self.assertEqual(req["method"], "POST")
                self.assertTrue(req["path"].startswith("/webhooks/"))
                self.assertIsInstance(req["body"], bytes)
                parsed = json.loads(req["body"].decode("utf-8"))
                self.assertIsInstance(parsed, dict)

                self.assertEqual(detect_provider(req["headers"]), expected_provider)
                self.assertEqual(
                    verify_hmac_signature(req["body"], req["headers"], secret),
                    ("verified", expected_header),
                )
                if preset_name not in ("telegram", "gitlab"):
                    self.assertEqual(
                        verify_hmac_signature(req["body"] + b" ", req["headers"], secret),
                        ("mismatch", expected_header),
                    )
                self.assertEqual(
                    verify_hmac_signature(req["body"], req["headers"], "wrong-secret"),
                    ("mismatch", expected_header),
                )
                self.assertEqual(
                    verify_hmac_signature(req["body"], req["headers"], None),
                    ("none", ""),
                )

                unsigned = generate_signed_preset(preset_name, secret=None)
                self.assertEqual(
                    verify_hmac_signature(unsigned["body"], unsigned["headers"], secret),
                    ("missing", ""),
                )

    def test_stripe_edge_cases(self) -> None:
        body = b'{"type":"invoice.paid"}'
        secret = "whsec_stripe"
        old_ts = "1500000000"
        sig = hmac.new(secret.encode("utf-8"), f"{old_ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()

        # Multiple v1 values (secret rotation) and historical timestamp with default check_timestamp=False.
        headers = [("Stripe-Signature", f"t={old_ts},v1=deadbeef,v1={sig}")]
        self.assertEqual(verify_hmac_signature(body, headers, secret), ("verified", "Stripe-Signature"))

        # Freshness check rejects stale timestamp when explicitly enabled.
        self.assertEqual(
            verify_hmac_signature(body, headers, secret, max_age_seconds=60, check_timestamp=True),
            ("mismatch", "Stripe-Signature"),
        )

        # Invalid timestamp fails safely.
        self.assertEqual(
            verify_hmac_signature(body, [("Stripe-Signature", f"t=bad,v1={sig}")], secret),
            ("mismatch", "Stripe-Signature"),
        )

    def test_slack_edge_cases(self) -> None:
        body = b'{"type":"event_callback"}'
        secret = "slack_signing_secret"
        old_ts = "1531420618"
        sig = hmac.new(
            secret.encode("utf-8"),
            f"v0:{old_ts}:".encode("utf-8") + body,
            hashlib.sha256,
        ).hexdigest()

        headers = [
            ("X-Slack-Request-Timestamp", old_ts),
            ("X-Slack-Signature", f"v0={sig}"),
        ]
        self.assertEqual(verify_hmac_signature(body, headers, secret), ("verified", "X-Slack-Signature"))
        self.assertEqual(
            verify_hmac_signature(body, headers, secret, max_age_seconds=60, check_timestamp=True),
            ("mismatch", "X-Slack-Signature"),
        )
        # Missing timestamp header fails verification.
        self.assertEqual(
            verify_hmac_signature(body, [("X-Slack-Signature", f"v0={sig}")], secret),
            ("mismatch", "X-Slack-Signature"),
        )
        # Wrong version prefix fails.
        self.assertEqual(
            verify_hmac_signature(
                body,
                [("X-Slack-Request-Timestamp", old_ts), ("X-Slack-Signature", f"v1={sig}")],
                secret,
            ),
            ("mismatch", "X-Slack-Signature"),
        )

    def test_token_and_custom_preset(self) -> None:
        body = b'{"custom":1}'
        self.assertEqual(
            verify_hmac_signature(
                body,
                [("X-Telegram-Bot-Api-Secret-Token", "  tg-secret-\u043a\u043b\u044e\u0447  ")],
                "tg-secret-\u043a\u043b\u044e\u0447",
            ),
            ("verified", "X-Telegram-Bot-Api-Secret-Token"),
        )
        self.assertEqual(
            verify_hmac_signature(body, [("X-Gitlab-Token", "wrong")], "right"),
            ("mismatch", "X-Gitlab-Token"),
        )

        custom = generate_signed_preset("custom", path="/hooks/custom", secret="s3cr3t", custom_body=body)
        self.assertEqual(custom["path"], "/hooks/custom")
        self.assertEqual(custom["body"], body)
        self.assertEqual(verify_hmac_signature(body, custom["headers"], "s3cr3t"), ("verified", "X-Hookjar-Signature"))

        with self.assertRaises(ValueError):
            generate_signed_preset("unknown-provider")


class TestDiffing(unittest.TestCase):
    def test_diff_json_headers_and_query(self) -> None:
        left = _make_request(
            req_id="left1",
            method="POST",
            path="/hooks/orders",
            query_string="env=staging&old=1&keep=yes",
            headers=[
                ("Content-Type", "application/json"),
                ("X-Env", "staging"),
                ("X-Only-Left", "drop"),
            ],
            body=json.dumps({"event": "order.created", "amount": 100, "meta": {"ok": True}}).encode("utf-8"),
            response_status=200,
        )
        right = _make_request(
            req_id="right2",
            method="PUT",
            path="/hooks/orders",
            query_string="env=prod&new=2&keep=yes",
            headers=[
                ("Content-Type", "application/json"),
                ("X-Env", "prod"),
                ("X-Only-Right", "added"),
            ],
            body=json.dumps({"event": "order.updated", "amount": 250, "meta": {"ok": True}}).encode("utf-8"),
            response_status=202,
        )

        diff = diff_requests(left, right)
        self.assertEqual(
            diff["summary"],
            {
                "same_method": False,
                "same_path": True,
                "same_status": False,
                "same_body": False,
            },
        )

        header_ops = {entry["name"].lower(): entry for entry in diff["headers_diff"]}
        self.assertEqual(header_ops["content-type"]["op"], "same")
        self.assertEqual(header_ops["x-env"]["op"], "chg")
        self.assertEqual(header_ops["x-only-left"]["op"], "del")
        self.assertEqual(header_ops["x-only-right"]["op"], "add")

        query_ops = {entry["name"]: entry for entry in diff["query_diff"]}
        self.assertEqual(query_ops["keep"]["op"], "same")
        self.assertEqual(query_ops["env"]["op"], "chg")
        self.assertEqual(query_ops["old"]["op"], "del")
        self.assertEqual(query_ops["new"]["op"], "add")

        body_types = {line["type"] for line in diff["body_diff"]}
        self.assertIn("hdr", body_types)
        self.assertIn("del", body_types)
        self.assertIn("add", body_types)

        rendered = format_diff_text(diff)
        self.assertIn("X-Env: staging -> prod", rendered)
        self.assertIn("+ X-Only-Right: added", rendered)
        self.assertIn("- X-Only-Left: drop", rendered)
        self.assertIn("order.updated", rendered)

    def test_diff_identical_json_reordered_keys_and_binary_diff(self) -> None:
        left = _make_request(body=b'{"b": 2, "a": 1}')
        right = _make_request(body=b'{"a":1,"b":2}')
        diff = diff_requests(left, right)
        self.assertTrue(diff["summary"]["same_body"])
        self.assertEqual(diff["body_diff"], [])
        self.assertIn("(no differences)", format_diff_text(diff))

        bin_left = _make_request(body=b"\x80\x81", content_type="application/octet-stream")
        bin_right = _make_request(body=b"\x82\x83", content_type="application/octet-stream")
        bin_diff = diff_requests(bin_left, bin_right)
        self.assertFalse(bin_diff["summary"]["same_body"])
        self.assertTrue(any(item["type"] == "add" for item in bin_diff["body_diff"]))

    def test_diff_redacts_secrets(self) -> None:
        left = _make_request(
            query_string="token=secret_q_left&page=1",
            headers=[("Authorization", "Bearer secret_hdr_left"), ("Content-Type", "application/json")],
            body=b'{"api_key": "secret_body_left", "status": "ok"}',
        )
        right = _make_request(
            query_string="token=secret_q_right&page=1",
            headers=[("Authorization", "Bearer secret_hdr_right"), ("Content-Type", "application/json")],
            body=b'{"api_key": "secret_body_right", "status": "ok"}',
        )

        diff = diff_requests(left, right, redact=True)
        rendered = format_diff_text(diff)
        for leak in ("secret_q_left", "secret_q_right", "secret_hdr_left", "secret_hdr_right", "secret_body_left", "secret_body_right"):
            self.assertNotIn(leak, rendered)


class TestExporter(unittest.TestCase):
    def _sample_records(self) -> list[CapturedRequest]:
        req1 = _make_request(
            req_id="rec1",
            seq=1,
            method="POST",
            path="/webhooks/stripe",
            query_string="access_token=query_secret_1&page=2",
            headers=[
                ("Host", "hooks.local:4040"),
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer header_secret_1"),
            ],
            body=json.dumps({"event": "invoice.paid", "secret": "body_secret_1"}).encode("utf-8"),
            response_status=200,
            response_headers=[
                ("Content-Type", "application/json"),
                ("Set-Cookie", "session=cookie_secret_1"),
            ],
            response_body=json.dumps({"received": True, "token": "resp_secret_1"}).encode("utf-8"),
            duration_ms=15.25,
        )
        req2 = _make_request(
            req_id="rec2",
            seq=2,
            method="POST",
            path="/webhooks/bin",
            headers=[("Content-Type", "application/octet-stream")],
            body=b"\xff\x00\xab",
            content_type="application/octet-stream",
            response_status=201,
            response_headers=[("Content-Type", "application/octet-stream")],
            response_body=b"\xfe\x01\xcd",
            duration_ms=4.5,
        )
        return [req1, req2]

    def test_export_json_redacted_and_unredacted(self) -> None:
        records = self._sample_records()
        payload_redacted, ctype, filename = export_requests(records, fmt="json", redact=True)
        self.assertEqual(ctype, "application/json; charset=utf-8")
        self.assertEqual(filename, "hookjar-export.json")

        text_redacted = payload_redacted.decode("utf-8")
        for secret in ("query_secret_1", "header_secret_1", "body_secret_1", "cookie_secret_1", "resp_secret_1"):
            self.assertNotIn(secret, text_redacted)

        parsed = json.loads(text_redacted)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["body_json"]["event"], "invoice.paid")
        self.assertEqual(parsed[1]["body_is_binary"], True)

        payload_raw, _, _ = export_requests(records, fmt="json", redact=False)
        text_raw = payload_raw.decode("utf-8")
        for secret in ("query_secret_1", "header_secret_1", "body_secret_1", "cookie_secret_1", "resp_secret_1"):
            self.assertIn(secret, text_raw)

    def test_export_ndjson(self) -> None:
        records = self._sample_records()
        payload, ctype, filename = export_requests(records, fmt="ndjson", redact=True)
        self.assertEqual(ctype, "application/x-ndjson; charset=utf-8")
        self.assertEqual(filename, "hookjar-export.ndjson")

        lines = payload.decode("utf-8").strip().splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        self.assertEqual(first["id"], "rec1")
        self.assertNotIn("header_secret_1", lines[0])

        empty_payload, _, _ = export_requests([], fmt="ndjson")
        self.assertEqual(empty_payload, b"")

    def test_export_har_1_2(self) -> None:
        records = self._sample_records()
        payload, ctype, filename = export_requests(records, fmt="har", redact=True)
        self.assertEqual(ctype, "application/json; charset=utf-8")
        self.assertEqual(filename, "hookjar-export.har")

        text = payload.decode("utf-8")
        for secret in ("query_secret_1", "header_secret_1", "body_secret_1", "cookie_secret_1", "resp_secret_1"):
            self.assertNotIn(secret, text)

        har = json.loads(text)
        log = har["log"]
        self.assertEqual(log["version"], "1.2")
        self.assertEqual(log["creator"]["name"], "hookjar")
        self.assertEqual(len(log["entries"]), 2)

        e1 = log["entries"][0]
        self.assertEqual(e1["startedDateTime"], records[0].created_at)
        self.assertEqual(e1["time"], 15.25)
        self.assertEqual(e1["request"]["method"], "POST")
        self.assertTrue(e1["request"]["url"].startswith("http://hooks.local:4040/webhooks/stripe?"))
        self.assertEqual(e1["request"]["httpVersion"], "HTTP/1.1")
        self.assertTrue(any(q["name"] == "page" and q["value"] == "2" for q in e1["request"]["queryString"]))
        self.assertIn("postData", e1["request"])
        self.assertGreater(e1["request"]["headersSize"], 0)
        self.assertGreater(e1["request"]["bodySize"], 0)

        self.assertEqual(e1["response"]["status"], 200)
        self.assertEqual(e1["response"]["statusText"], "OK")
        self.assertIn("content", e1["response"])
        self.assertIn("timings", e1)

        # Binary response uses base64 encoding per HAR 1.2.
        e2 = log["entries"][1]
        self.assertEqual(e2["response"]["content"]["encoding"], "base64")
        self.assertEqual(base64.b64decode(e2["response"]["content"]["text"]), b"\xfe\x01\xcd")

        with self.assertRaises(ValueError):
            export_requests(records, fmt="xml")


if __name__ == "__main__":
    unittest.main()
