from __future__ import annotations

import contextlib
import http.client
import io
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path

from hookjar.cli import main
from hookjar.rules import MockRule
from hookjar.server import ServerConfig, start_server
from hookjar.storage import RequestStore


class TestServerSecurityAndV2(unittest.TestCase):
    def test_security_headers_dns_rebinding_csrf_ssrf_and_auth(self) -> None:
        store = RequestStore(":memory:")
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            ui_token="s3cret-ui-tok",
            rules=[MockRule(path_prefix="/webhooks/gh", methods=["POST"], status=202, secret="rule-sec")],
        )
        srv = start_server(config, store)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        try:
            port = srv.server_port

            # 1. DNS rebinding blocked on /_ui and /_api/*
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/_ui", headers={"Host": f"evil.example:{port}"})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 403)

            # 2. /_ui returns strict CSP with per-response nonce
            c.request("GET", "/_ui")
            ui_resp = c.getresponse()
            ui_body = ui_resp.read().decode("utf-8")
            self.assertEqual(ui_resp.status, 200)
            csp = ui_resp.getheader("Content-Security-Policy") or ""
            m = re.search(r"'nonce-([^']+)'", csp)
            self.assertIsNotNone(m)
            assert m is not None
            self.assertIn(f'nonce="{m.group(1)}"', ui_body)
            self.assertNotIn("__CSP_NONCE__", ui_body)
            self.assertEqual(ui_resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(ui_resp.getheader("X-Frame-Options"), "DENY")

            # 3. Unauthenticated /_api/health returns 401
            c.request("GET", "/_api/health")
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 401)

            # 4. Cross-origin CSRF blocked on /_api/*
            c.request(
                "POST",
                "/_api/auth/login",
                body=b'{"token":"s3cret-ui-tok"}',
                headers={"Content-Type": "application/json", "Origin": "https://evil.com"},
            )
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 403)

            # 5. Valid login issues HttpOnly SameSite=Strict cookie
            c.request(
                "POST",
                "/_api/auth/login",
                body=b'{"token":"s3cret-ui-tok"}',
                headers={"Content-Type": "application/json"},
            )
            login_resp = c.getresponse()
            login_resp.read()
            self.assertEqual(login_resp.status, 200)
            cookie_hdr = login_resp.getheader("Set-Cookie") or ""
            self.assertIn("HttpOnly", cookie_hdr)
            self.assertIn("SameSite=Strict", cookie_hdr)
            cookie_pair = cookie_hdr.split(";", 1)[0]

            # 6. Authenticated /_api/rules hides raw secret
            c.request("GET", "/_api/rules", headers={"Cookie": cookie_pair})
            rules_data = json.loads(c.getresponse().read())
            self.assertEqual(len(rules_data["rules"]), 1)
            self.assertTrue(rules_data["rules"][0]["has_secret"])
            self.assertNotIn("rule-sec", json.dumps(rules_data))

            # 7. Capture request with secret and verify redaction vs reveal + SSRF block
            c.request(
                "POST",
                "/webhooks/stripe?api_key=sk_live_secret123",
                body=b'{"token":"tok_abc","amount":500}',
                headers={"Content-Type": "application/json", "Authorization": "Bearer supersecret"},
            )
            c.getresponse().read()

            c.request("GET", "/_api/requests?redact=1", headers={"Authorization": "Bearer s3cret-ui-tok"})
            list_redacted = json.loads(c.getresponse().read())
            req_id = list_redacted["requests"][0]["id"]
            self.assertNotIn("sk_live_secret123", list_redacted["requests"][0]["query_string"])

            c.request("GET", f"/_api/requests/{req_id}?redact=1", headers={"Cookie": cookie_pair})
            det_redacted = json.loads(c.getresponse().read())
            self.assertNotIn("supersecret", json.dumps(det_redacted))
            self.assertNotIn("tok_abc", json.dumps(det_redacted))

            c.request("GET", f"/_api/requests/{req_id}?redact=0", headers={"Cookie": cookie_pair})
            det_revealed = json.loads(c.getresponse().read())
            self.assertIn("supersecret", json.dumps(det_revealed))
            self.assertIn("tok_abc", json.dumps(det_revealed))

            # 8. SSRF block on metadata replay target
            c.request(
                "POST",
                f"/_api/requests/{req_id}/replay",
                body=b'{"to":"http://169.254.169.254/latest/meta-data/"}',
                headers={"Content-Type": "application/json", "Cookie": cookie_pair},
            )
            ssrf_resp = c.getresponse()
            ssrf_resp.read()
            self.assertEqual(ssrf_resp.status, 403)

            # 9. /_api/send preset + /_api/diff + /_api/export HAR
            c.request(
                "POST",
                "/_api/send",
                body=json.dumps({"provider": "github", "path": "/webhooks/gh", "secret": "rule-sec"}).encode(),
                headers={"Content-Type": "application/json", "Cookie": cookie_pair},
            )
            send_resp = json.loads(c.getresponse().read())
            self.assertEqual(send_resp["status"], 202)
            req_id_2 = send_resp["id"]

            c.request("GET", f"/_api/diff?a={req_id}&b={req_id_2}&redact=1", headers={"Cookie": cookie_pair})
            diff_data = json.loads(c.getresponse().read())
            self.assertIn("body_diff", diff_data)
            self.assertIn("headers_diff", diff_data)

            c.request("GET", "/_api/export?format=har&redact=1", headers={"Cookie": cookie_pair})
            har_resp = c.getresponse()
            har_data = json.loads(har_resp.read())
            self.assertEqual(har_data["log"]["version"], "1.2")
            self.assertEqual(len(har_data["log"]["entries"]), 2)
            self.assertNotIn("supersecret", json.dumps(har_data))

            c.close()
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_rate_limit_and_scrub_secrets_storage(self) -> None:
        store = RequestStore(":memory:")
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            scrub_secrets=True,
            rate_limit_rps=0.1,
            rate_limit_burst=2,
        )
        srv = start_server(config, store)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            for _ in range(2):
                c.request(
                    "POST",
                    "/hook?token=raw_q",
                    body=b'{"password":"raw_password"}',
                    headers={"Content-Type": "application/json", "Authorization": "Bearer raw_hdr"},
                )
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 200)

            c.request("POST", "/hook", body=b"{}")
            r3 = c.getresponse()
            r3.read()
            self.assertEqual(r3.status, 429)
            c.close()

            stored = store.list(limit=1)[0]
            self.assertNotIn(b"raw_password", stored.body)
            self.assertNotIn("raw_q", stored.query_string)
            self.assertNotIn("raw_hdr", json.dumps(stored.headers))
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_cli_diff_export_and_send(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "v2.db"
            store = RequestStore(db_path)
            r1 = store.add(
                method="POST",
                path="/webhooks/stripe",
                query_string="env=prod",
                remote_addr="127.0.0.1",
                headers=[("Authorization", "Bearer cli_secret")],
                body=b'{"amount":100,"token":"secret_tok"}',
                content_type="application/json",
                signature_status="none",
                signature_header="",
                response_status=200,
                response_headers=[],
                response_body=b"{}",
                duration_ms=1.0,
            )
            r2 = store.add(
                method="POST",
                path="/webhooks/stripe",
                query_string="env=prod",
                remote_addr="127.0.0.1",
                headers=[("Authorization", "Bearer cli_secret2")],
                body=b'{"amount":200,"token":"secret_tok2"}',
                content_type="application/json",
                signature_status="none",
                signature_header="",
                response_status=200,
                response_headers=[],
                response_body=b"{}",
                duration_ms=1.5,
            )
            store.close()

            har_out = Path(tmp) / "bundle.har"
            self.assertEqual(main(["diff", r1.id[:5], r2.id[:5], "--db", str(db_path)]), 0)
            self.assertEqual(main(["export", "-f", "har", "-o", str(har_out), "--db", str(db_path)]), 0)
            har_text = har_out.read_text(encoding="utf-8")
            self.assertNotIn("cli_secret", har_text)
            self.assertNotIn("secret_tok", har_text)

            # Live server test for `hookjar send`
            srv_store = RequestStore(":memory:")
            srv = start_server(ServerConfig(host="127.0.0.1", port=0, secret="s1"), srv_store)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                rc = main(["send", "stripe", "--to", f"http://127.0.0.1:{srv.server_port}", "--secret", "s1"])
                self.assertEqual(rc, 0)
                items = srv_store.list(limit=1)
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0].signature_status, "verified")
            finally:
                srv.shutdown()
                srv.server_close()
                srv_store.close()

    def test_glorp_easter_egg_endpoint_and_preset(self) -> None:
        store = RequestStore(":memory:")
        config = ServerConfig(host="127.0.0.1", port=0, secret="glorp-secret")
        srv = start_server(config, store)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        try:
            port = srv.server_port
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

            # Host header check applies to /_glorp just like /_ui and /_api/*
            c.request("GET", "/_glorp", headers={"Host": f"evil.example:{port}"})
            blocked = c.getresponse()
            blocked.read()
            self.assertEqual(blocked.status, 403)

            # Allowed Host returns HTTP 418 teapot JSON and nosniff
            c.request("GET", "/_glorp")
            glorp_resp = c.getresponse()
            glorp_body = json.loads(glorp_resp.read().decode("utf-8"))
            self.assertEqual(glorp_resp.status, 418)
            self.assertEqual(glorp_resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(
                glorp_body,
                {
                    "status": "glorping",
                    "species": "felis-extraterrestria",
                    "message": "webhooks safe on localhost, keep vibing",
                    "ascii": "  /\\_/\\  ( o.o )  > ^ <",
                },
            )
            self.assertEqual(store.count(), 0)

            # POST /_api/send with provider="glorp" captures with provider == "glorp"
            c.request(
                "POST",
                "/_api/send",
                body=json.dumps({"provider": "glorp"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            send_resp = c.getresponse()
            send_data = json.loads(send_resp.read().decode("utf-8"))
            self.assertEqual(send_resp.status, 200)
            self.assertEqual(send_data["provider"], "glorp")
            self.assertEqual(send_data["path"], "/webhooks/glorp")

            req_id = send_data["id"]
            c.request("GET", f"/_api/requests/{req_id}")
            detail = json.loads(c.getresponse().read().decode("utf-8"))
            self.assertEqual(detail["provider"], "glorp")
            self.assertEqual(detail["path"], "/webhooks/glorp")
            self.assertIn(["X-Alien-Cat", "glorp"], detail["headers"])
            self.assertEqual(
                detail["body_json"],
                {
                    "event": "glorp.vibe_check",
                    "from": "mothership",
                    "compilers": ["gemini", "claude", "tab"],
                    "status": "vibing",
                    "coffee_remaining": 0.12,
                },
            )

            # CLI `hookjar send glorp` with secret verifies cleanly
            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(["send", "glorp", "--to", f"http://127.0.0.1:{port}", "--secret", "glorp-secret"])
            self.assertEqual(rc, 0)
            latest = store.list(limit=1)[0]
            self.assertEqual(latest.to_summary_dict()["provider"], "glorp")
            self.assertEqual(latest.signature_status, "verified")
            self.assertEqual(latest.signature_header, "X-Hookjar-Signature")

            c.close()
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_simulator_api_and_cli_sim(self) -> None:
        import time

        store = RequestStore(":memory:")
        srv = start_server(ServerConfig(host="127.0.0.1", port=0, secret="sim-sec"), store)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            port = srv.server_port
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

            c.request(
                "POST",
                "/_api/sim/start",
                body=b'{"rate": 10, "max_events": 4, "chaos": true}',
                headers={"Content-Type": "application/json"},
            )
            start_data = json.loads(c.getresponse().read())
            self.assertTrue(start_data["ok"])
            self.assertTrue(start_data["running"])

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and store.count() < 3:
                time.sleep(0.05)

            c.request("GET", "/_api/sim/status")
            status_data = json.loads(c.getresponse().read())
            self.assertGreaterEqual(status_data["sent_count"], 2)

            c.request("POST", "/_api/sim/stop", body=b"{}", headers={"Content-Type": "application/json"})
            stop_data = json.loads(c.getresponse().read())
            self.assertTrue(stop_data["ok"])
            self.assertFalse(stop_data["running"])
            c.close()

            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(["sim", "--to", f"http://127.0.0.1:{port}", "--rate", "10", "--count", "3", "--quiet"])
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(store.count(), 5)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_echo_rule_form_delete_and_stats_cli(self) -> None:
        store = RequestStore(":memory:")
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            rules=[MockRule(path_prefix="/webhooks/echo", methods=["POST"], status=201, echo=True)],
        )
        srv = start_server(config, store)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            port = srv.server_port
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

            # Echo rule returns parsed request JSON
            c.request(
                "POST",
                "/webhooks/echo?src=ci",
                body=b'{"hello":"world"}',
                headers={"Content-Type": "application/json"},
            )
            echo_resp = c.getresponse()
            echo_data = json.loads(echo_resp.read())
            self.assertEqual(echo_resp.status, 201)
            self.assertTrue(echo_data["echo"])
            self.assertEqual(echo_data["json"], {"hello": "world"})
            self.assertEqual(echo_data["query"], "src=ci")

            # Form-urlencoded payload parses cleanly in detail API with redaction
            c.request(
                "POST",
                "/slack/cmd",
                body=b"token=xoxb-secret-1&text=%2Fdeploy+prod",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            c.getresponse().read()

            listed = json.loads(
                (
                    lambda: (c.request("GET", "/_api/requests"), c.getresponse().read())[1]
                )()
            )
            form_id = listed["requests"][0]["id"]
            echo_id = listed["requests"][1]["id"]

            c.request("GET", f"/_api/requests/{form_id}?redact=1")
            form_redacted = json.loads(c.getresponse().read())
            self.assertEqual(form_redacted["body_form"], [["token", "[REDACTED]"], ["text", "/deploy prod"]])

            c.request("GET", f"/_api/requests/{form_id}?redact=0")
            form_raw = json.loads(c.getresponse().read())
            self.assertEqual(form_raw["body_form"], [["token", "xoxb-secret-1"], ["text", "/deploy prod"]])

            # Delete single request via API
            c.request("DELETE", f"/_api/requests/{echo_id}")
            del_resp = c.getresponse()
            del_data = json.loads(del_resp.read())
            self.assertEqual(del_resp.status, 200)
            self.assertTrue(del_data["deleted"])
            self.assertEqual(store.count(), 1)

            c.request("DELETE", "/_api/requests/doesnotexist")
            missing_resp = c.getresponse()
            missing_resp.read()
            self.assertEqual(missing_resp.status, 404)
            c.close()

            # CLI stats & delete
            with tempfile.TemporaryDirectory() as tmp:
                db_path = Path(tmp) / "stats.db"
                cli_store = RequestStore(db_path)
                rec = cli_store.add(
                    method="POST",
                    path="/hook/a",
                    query_string="",
                    remote_addr="127.0.0.1",
                    headers=[],
                    body=b"{}",
                    content_type="application/json",
                    signature_status="verified",
                    signature_header="X-Hub-Signature-256",
                    response_status=200,
                    response_headers=[],
                    response_body=b"{}",
                    duration_ms=2.0,
                )
                cli_store.close()

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = main(["stats", "--db", str(db_path), "--json"])
                self.assertEqual(rc, 0)
                st = json.loads(buf.getvalue())
                self.assertEqual(st["total"], 1)
                self.assertEqual(st["top_paths"], [{"path": "/hook/a", "count": 1}])

                with contextlib.redirect_stdout(io.StringIO()):
                    rc = main(["delete", rec.id[:5], "--db", str(db_path)])
                self.assertEqual(rc, 0)
                self.assertEqual(main(["delete", rec.id[:5], "--db", str(db_path)]), 1)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()


if __name__ == "__main__":
    unittest.main()
