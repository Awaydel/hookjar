from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hookjar.storage import CapturedRequest, RequestStore


class TestRequestStore(unittest.TestCase):
    @staticmethod
    def _add_req(
        store: RequestStore,
        *,
        path: str = "/hook",
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        content_type: str = "text/plain",
        signature_status: str = "none",
        response_status: int = 200,
        duration_ms: float = 1.0,
    ) -> CapturedRequest:
        return store.add(
            method="POST",
            path=path,
            query_string="",
            remote_addr="127.0.0.1",
            headers=headers or [],
            body=body,
            content_type=content_type,
            signature_status=signature_status,
            signature_header="",
            response_status=response_status,
            response_headers=[],
            response_body=b"",
            duration_ms=duration_ms,
        )
    def test_add_get_and_prefix_lookup(self) -> None:
        store = RequestStore(":memory:", max_rows=50)
        try:
            rec = store.add(
                method="post",
                path="/webhooks/stripe",
                query_string="mode=test",
                remote_addr="127.0.0.1",
                headers=[("Content-Type", "application/json"), ("X-Dup", "1"), ("X-Dup", "2")],
                body=b'{"event":"paid"}',
                content_type="application/json",
                signature_status="verified",
                signature_header="X-Signature-256",
                response_status=200,
                response_headers=[("Content-Type", "application/json")],
                response_body=b'{"ok":true}',
                duration_ms=4.25,
            )
            self.assertEqual(rec.method, "POST")
            self.assertEqual(store.count(), 1)

            by_id = store.get(rec.id)
            self.assertIsNotNone(by_id)
            assert by_id is not None
            self.assertEqual(by_id.headers[1:], [("X-Dup", "1"), ("X-Dup", "2")])

            by_prefix = store.get(rec.id[:4])
            self.assertIsNotNone(by_prefix)
            assert by_prefix is not None
            self.assertEqual(by_prefix.id, rec.id)
        finally:
            store.close()

    def test_retention_pruning_and_filters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            store = RequestStore(db_path, max_rows=3)
            try:
                for idx in range(5):
                    store.add(
                        method="GET" if idx % 2 == 0 else "POST",
                        path=f"/hook/{idx}",
                        query_string="",
                        remote_addr="127.0.0.1",
                        headers=[],
                        body=f"payload-{idx}".encode(),
                        content_type="text/plain",
                        signature_status="none",
                        signature_header="",
                        response_status=200,
                        response_headers=[],
                        response_body=b"",
                        duration_ms=1.0,
                    )

                self.assertEqual(store.count(), 3)
                items = store.list(limit=10)
                self.assertEqual([i.path for i in items], ["/hook/4", "/hook/3", "/hook/2"])

                posts = store.list(method="post")
                self.assertEqual([i.path for i in posts], ["/hook/3"])

                searched = store.list(search="payload-4")
                self.assertEqual(len(searched), 1)
                self.assertEqual(searched[0].path, "/hook/4")

                cleared = store.clear()
                self.assertEqual(cleared, 3)
                self.assertEqual(store.count(), 0)
            finally:
                store.close()

    def test_binary_payload_detail(self) -> None:
        store = RequestStore(":memory:")
        try:
            rec = store.add(
                method="PUT",
                path="/upload",
                query_string="",
                remote_addr="127.0.0.1",
                headers=[],
                body=b"\x00\xff\xfe\x80",
                content_type="application/octet-stream",
                signature_status="none",
                signature_header="",
                response_status=204,
                response_headers=[],
                response_body=b"",
                duration_ms=0.5,
            )
            detail = rec.to_detail_dict()
            self.assertTrue(detail["body_is_binary"])
            self.assertIsNone(detail["body_text"])
            self.assertIsNotNone(detail["body_base64"])
            self.assertIsNone(detail["body_form"])
        finally:
            store.close()

    def test_body_form_parsing_and_redaction(self) -> None:
        store = RequestStore(":memory:")
        try:
            form_rec = self._add_req(
                store,
                path="/form",
                headers=[("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")],
                body=b"user=alice&token=secret123&password=hunter2&empty=&dup=1&dup=2&note=Bearer%20tok999",
                content_type="application/x-www-form-urlencoded; charset=UTF-8",
            )
            plain = form_rec.to_detail_dict(redact=False)
            self.assertEqual(
                plain["body_form"],
                [
                    ["user", "alice"],
                    ["token", "secret123"],
                    ["password", "hunter2"],
                    ["empty", ""],
                    ["dup", "1"],
                    ["dup", "2"],
                    ["note", "Bearer tok999"],
                ],
            )
            masked = form_rec.to_detail_dict(redact=True)
            self.assertEqual(
                masked["body_form"],
                [
                    ["user", "alice"],
                    ["token", "[REDACTED]"],
                    ["password", "[REDACTED]"],
                    ["empty", ""],
                    ["dup", "1"],
                    ["dup", "2"],
                    ["note", "Bearer [REDACTED]"],
                ],
            )

            json_rec = self._add_req(store, path="/json", body=b'{"a":1}', content_type="application/json")
            self.assertIsNone(json_rec.to_detail_dict()["body_form"])

            bad_utf8 = self._add_req(
                store,
                path="/bad-form",
                body=b"token=\xff\xfe",
                content_type="application/x-www-form-urlencoded",
            )
            bad_detail = bad_utf8.to_detail_dict(redact=True)
            self.assertTrue(bad_detail["body_is_binary"])
            self.assertIsNone(bad_detail["body_form"])
        finally:
            store.close()

    def test_delete_exact_prefix_and_missing(self) -> None:
        store = RequestStore(":memory:")
        try:
            r1 = self._add_req(store, path="/one", body=b"1")
            r2 = self._add_req(store, path="/two", body=b"2")
            with store._lock:
                store._conn.execute("UPDATE requests SET id = 'abcd111111' WHERE seq = ?", (r1.seq,))
                store._conn.execute("UPDATE requests SET id = 'abcd222222' WHERE seq = ?", (r2.seq,))
                store._conn.commit()

            self.assertFalse(store.delete(""))
            self.assertFalse(store.delete("missing"))
            self.assertFalse(store.delete("%"))
            self.assertFalse(store.delete("abcd"))
            self.assertEqual(store.count(), 2)

            self.assertTrue(store.delete("abcd1"))
            self.assertIsNone(store.get("abcd111111"))
            self.assertEqual(store.count(), 1)

            self.assertTrue(store.delete("abcd222222"))
            self.assertEqual(store.count(), 0)
            self.assertFalse(store.delete("abcd222222"))
        finally:
            store.close()

    def test_stats_top_paths(self) -> None:
        store = RequestStore(":memory:")
        try:
            empty = store.stats()
            self.assertEqual(empty["total"], 0)
            self.assertEqual(empty["top_paths"], [])

            entries = [
                ("/a", 200, "verified"),
                ("/a", 201, "verified"),
                ("/a", 204, "none"),
                ("/c", 404, "mismatch"),
                ("/c", 400, "none"),
                ("/b", 500, "none"),
                ("/b", 502, "none"),
                ("/f", 200, "none"),
                ("/e", 200, "none"),
                ("/d", 200, "none"),
            ]
            for path, status, sig_status in entries:
                self._add_req(
                    store,
                    path=path,
                    body=b"{}",
                    content_type="application/json",
                    signature_status=sig_status,
                    response_status=status,
                    duration_ms=2.0,
                )

            st = store.stats()
            self.assertEqual(st["total"], 10)
            self.assertEqual(st["status_2xx"], 6)
            self.assertEqual(st["status_4xx"], 2)
            self.assertEqual(st["status_5xx"], 2)
            self.assertEqual(st["avg_duration_ms"], 2.0)
            self.assertEqual(st["verified_signatures"], 2)
            self.assertEqual(st["mismatch_signatures"], 1)
            self.assertEqual(
                st["top_paths"],
                [
                    {"path": "/a", "count": 3},
                    {"path": "/b", "count": 2},
                    {"path": "/c", "count": 2},
                    {"path": "/d", "count": 1},
                    {"path": "/e", "count": 1},
                ],
            )
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
