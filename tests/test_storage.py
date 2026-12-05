from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hookjar.storage import RequestStore


class TestRequestStore(unittest.TestCase):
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
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
