from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hookjar.rules import MockRule
from hookjar.server import ServerConfig, start_server
from hookjar.storage import RequestStore


class _DownstreamHandler(BaseHTTPRequestHandler):
    received: list[tuple[str, str, bytes, dict[str, str]]] = []

    def log_message(self, format: str, *args: object) -> None:
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        self.received.append((self.command, self.path, body, dict(self.headers.items())))
        payload = json.dumps({"downstream": True, "path": self.path}).encode("utf-8")
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()


class TestServerEndToEnd(unittest.TestCase):
    def test_capture_sse_replay_and_ui(self) -> None:
        _DownstreamHandler.received.clear()
        downstream = ThreadingHTTPServer(("127.0.0.1", 0), _DownstreamHandler)
        ds_thread = threading.Thread(target=downstream.serve_forever, daemon=True)
        ds_thread.start()

        store = RequestStore(":memory:")
        secret = "webhook-secret"
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            secret=secret,
            rules=[
                MockRule(
                    path_prefix="/webhooks/github",
                    methods=["POST"],
                    status=202,
                    headers={"Content-Type": "application/json"},
                    body=b'{"accepted":true}',
                )
            ],
        )
        srv = start_server(config, store)
        srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_thread.start()

        try:
            # Open an SSE listener first so we verify live event delivery.
            sse_conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            sse_conn.request("GET", "/_api/events")
            sse_resp = sse_conn.getresponse()
            self.assertEqual(sse_resp.status, 200)

            payload = b'{"ref":"refs/heads/main"}'
            sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

            c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            c.request(
                "POST",
                "/webhooks/github?repo=hookjar",
                body=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Hub-Signature-256": sig,
                },
            )
            r = c.getresponse()
            self.assertEqual(r.status, 202)
            self.assertEqual(json.loads(r.read()), {"accepted": True})
            c.close()

            # Read SSE frames until the request event arrives.
            sse_buf = b""
            for _ in range(10):
                line = sse_resp.readline()
                sse_buf += line
                if b"event: request" in sse_buf and line == b"\n":
                    break
            sse_text = sse_buf.decode("utf-8")
            self.assertIn("event: request", sse_text)
            self.assertIn("/webhooks/github", sse_text)
            sse_conn.close()

            # Check API listing + detail + curl export.
            api = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            api.request("GET", "/_api/requests")
            list_data = json.loads(api.getresponse().read())
            self.assertEqual(list_data["total"], 1)
            req_id = list_data["requests"][0]["id"]
            self.assertEqual(list_data["requests"][0]["signature_status"], "verified")

            api.request("GET", f"/_api/requests/{req_id}")
            detail = json.loads(api.getresponse().read())
            self.assertEqual(detail["body_json"], {"ref": "refs/heads/main"})
            self.assertIn("curl -X POST", detail["curl"])

            # Replay to downstream server.
            replay_body = json.dumps({"to": f"http://127.0.0.1:{downstream.server_port}/target"}).encode()
            api.request(
                "POST",
                f"/_api/requests/{req_id}/replay",
                body=replay_body,
                headers={"Content-Type": "application/json"},
            )
            replay_resp = json.loads(api.getresponse().read())
            self.assertEqual(replay_resp["status"], 201)
            self.assertEqual(replay_resp["body_json"], {"downstream": True, "path": "/target?repo=hookjar"})
            self.assertEqual(len(_DownstreamHandler.received), 1)
            self.assertEqual(_DownstreamHandler.received[0][3].get("X-Hookjar-Replay"), "true")

            # Verify UI HTML loads.
            api.request("GET", "/_ui")
            ui_resp = api.getresponse()
            self.assertEqual(ui_resp.status, 200)
            self.assertIn(b"hookjar", ui_resp.read())

            # Clear store.
            api.request("DELETE", "/_api/requests")
            clear_data = json.loads(api.getresponse().read())
            self.assertEqual(clear_data["deleted"], 1)
            api.close()
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
            downstream.shutdown()
            downstream.server_close()

    def test_forward_proxy_and_chunked_body(self) -> None:
        _DownstreamHandler.received.clear()
        downstream = ThreadingHTTPServer(("127.0.0.1", 0), _DownstreamHandler)
        threading.Thread(target=downstream.serve_forever, daemon=True).start()

        store = RequestStore(":memory:")
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            forward_to=f"http://127.0.0.1:{downstream.server_port}/api",
        )
        srv = start_server(config, store)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            chunked_payload = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            raw_req = (
                b"POST /events?a=1 HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n" + chunked_payload
            )
            conn.connect()
            conn.sock.sendall(raw_req)
            resp = http.client.HTTPResponse(conn.sock)
            resp.begin()
            resp_body = json.loads(resp.read())
            conn.close()

            self.assertEqual(resp.status, 201)
            self.assertEqual(resp_body["path"], "/api/events?a=1")
            self.assertEqual(_DownstreamHandler.received[0][2], b"hello world")

            stored = store.list(limit=1)[0]
            self.assertEqual(stored.body, b"hello world")
            self.assertEqual(stored.response_status, 201)
            self.assertIn("/api/events?a=1", stored.forwarded_to or "")
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
            downstream.shutdown()
            downstream.server_close()


if __name__ == "__main__":
    unittest.main()
