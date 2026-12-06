from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from hookjar.cli import main
from hookjar.storage import RequestStore


class _EchoTarget(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        out = json.dumps({"echo": body.decode("utf-8")}).encode("utf-8")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class TestCLI(unittest.TestCase):
    def test_list_show_curl_replay_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            store = RequestStore(db_path)
            rec = store.add(
                method="POST",
                path="/hooks/pay",
                query_string="env=dev",
                remote_addr="127.0.0.1",
                headers=[("Content-Type", "application/json")],
                body=b'{"amount":100}',
                content_type="application/json",
                signature_status="none",
                signature_header="",
                response_status=200,
                response_headers=[],
                response_body=b'{"ok":true}',
                duration_ms=2.0,
            )
            store.close()

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["list", "--db", str(db_path), "--json"])
            self.assertEqual(rc, 0)
            listed = json.loads(buf.getvalue())
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["id"], rec.id)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["show", rec.id[:5], "--db", str(db_path)])
            self.assertEqual(rc, 0)
            self.assertIn("/hooks/pay?env=dev", buf.getvalue())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["curl", rec.id, "--db", str(db_path)])
            self.assertEqual(rc, 0)
            self.assertIn("curl -X POST", buf.getvalue())

            target = ThreadingHTTPServer(("127.0.0.1", 0), _EchoTarget)
            threading.Thread(target=target.serve_forever, daemon=True).start()
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(
                        [
                            "replay",
                            rec.id,
                            "--to",
                            f"http://127.0.0.1:{target.server_port}/receive",
                            "--db",
                            str(db_path),
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertIn("status: 200", buf.getvalue())
                self.assertIn("amount", buf.getvalue())
            finally:
                target.shutdown()
                target.server_close()

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["clear", "--db", str(db_path)])
            self.assertEqual(rc, 0)
            self.assertIn("cleared 1 request(s)", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
