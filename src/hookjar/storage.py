from __future__ import annotations

import base64
import json
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from hookjar.rules import detect_provider
from hookjar.security import (
    redact_body_bytes,
    redact_headers,
    redact_query_string,
)


@dataclass(slots=True)
class CapturedRequest:
    id: str
    seq: int
    created_at: str
    method: str
    path: str
    query_string: str
    remote_addr: str
    headers: list[tuple[str, str]]
    body: bytes
    body_size: int
    content_type: str
    signature_status: str
    signature_header: str
    response_status: int
    response_headers: list[tuple[str, str]]
    response_body: bytes
    duration_ms: float
    forwarded_to: str | None = None
    error: str | None = None

    def body_preview(self, limit: int = 200, *, redact: bool = False) -> str:
        raw = redact_body_bytes(self.body, self.content_type) if redact else self.body
        if not raw:
            return ""
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return f"<binary {self.body_size} bytes>"
        compact = " ".join(text.split())
        if len(compact) > limit:
            return compact[: limit - 3] + "..."
        return compact

    def to_summary_dict(self, *, redact: bool = False) -> dict[str, Any]:
        query = redact_query_string(self.query_string) if redact else self.query_string
        forwarded = _redact_url_query(self.forwarded_to) if redact else self.forwarded_to
        return {
            "id": self.id,
            "seq": self.seq,
            "created_at": self.created_at,
            "method": self.method,
            "path": self.path,
            "query_string": query,
            "remote_addr": self.remote_addr,
            "body_size": self.body_size,
            "content_type": self.content_type,
            "provider": detect_provider(self.headers),
            "signature_status": self.signature_status,
            "response_status": self.response_status,
            "duration_ms": round(self.duration_ms, 2),
            "forwarded_to": forwarded,
            "error": self.error,
            "preview": self.body_preview(redact=redact),
        }

    def to_detail_dict(self, *, redact: bool = False) -> dict[str, Any]:
        headers = redact_headers(self.headers) if redact else self.headers
        resp_headers = redact_headers(self.response_headers) if redact else self.response_headers
        raw_body = redact_body_bytes(self.body, self.content_type) if redact else self.body
        resp_ct = _find_header(resp_headers, "content-type")
        raw_resp_body = redact_body_bytes(self.response_body, resp_ct) if redact else self.response_body

        req_text, req_is_binary, req_json = _decode_payload(raw_body, self.content_type)
        resp_text, resp_is_binary, resp_json = _decode_payload(raw_resp_body, resp_ct)

        body_form: list[list[str]] | None = None
        if req_text is not None and "application/x-www-form-urlencoded" in self.content_type.lower():
            form_text = redact_query_string(req_text) if redact else req_text
            body_form = [[k, v] for k, v in parse_qsl(form_text, keep_blank_values=True)]

        data = self.to_summary_dict(redact=redact)
        data.update(
            {
                "headers": [[k, v] for k, v in headers],
                "signature_header": self.signature_header,
                "body_text": req_text,
                "body_json": req_json,
                "body_form": body_form,
                "body_is_binary": req_is_binary,
                "body_base64": base64.b64encode(raw_body).decode("ascii") if req_is_binary else None,
                "response_headers": [[k, v] for k, v in resp_headers],
                "response_body_text": resp_text,
                "response_body_json": resp_json,
                "response_body_is_binary": resp_is_binary,
                "response_body_size": len(raw_resp_body),
            }
        )
        return data


def _redact_url_query(url: str | None) -> str | None:
    if not url or "?" not in url:
        return url
    base, query = url.split("?", 1)
    redacted_q = redact_query_string(query)
    return f"{base}?{redacted_q}" if redacted_q else base


def _find_header(headers: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return ""


def _decode_payload(raw: bytes, content_type: str) -> tuple[str | None, bool, Any]:
    if not raw:
        return "", False, None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, True, None

    looks_json = "json" in content_type.lower() or text.lstrip().startswith(("{", "["))
    if looks_json:
        try:
            parsed = json.loads(text)
            return text, False, parsed
        except ValueError:
            pass
    return text, False, None


class RequestStore:
    """Thread-safe SQLite store for captured HTTP requests."""

    def __init__(self, db_path: str | Path = ":memory:", max_rows: int = 1000) -> None:
        self.db_path = str(db_path)
        self.max_rows = max_rows
        self._lock = threading.Lock()

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                # WAL lets concurrent readers stay fast without blocking incoming captures.
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS requests (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    query_string TEXT NOT NULL,
                    remote_addr TEXT NOT NULL,
                    headers_json TEXT NOT NULL,
                    body BLOB NOT NULL,
                    body_size INTEGER NOT NULL,
                    content_type TEXT NOT NULL,
                    signature_status TEXT NOT NULL,
                    signature_header TEXT NOT NULL,
                    response_status INTEGER NOT NULL,
                    response_headers_json TEXT NOT NULL,
                    response_body BLOB NOT NULL,
                    duration_ms REAL NOT NULL,
                    forwarded_to TEXT,
                    error TEXT
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_requests_method_seq ON requests (method, seq DESC)"
            )
            self._conn.commit()

    def add(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        remote_addr: str,
        headers: list[tuple[str, str]],
        body: bytes,
        content_type: str,
        signature_status: str,
        signature_header: str,
        response_status: int,
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        duration_ms: float,
        forwarded_to: str | None = None,
        error: str | None = None,
    ) -> CapturedRequest:
        req_id = secrets.token_hex(5)
        created_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        headers_json = json.dumps([[k, v] for k, v in headers], ensure_ascii=False)
        resp_headers_json = json.dumps([[k, v] for k, v in response_headers], ensure_ascii=False)
        body_size = len(body)

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO requests (
                    id, created_at, method, path, query_string, remote_addr,
                    headers_json, body, body_size, content_type,
                    signature_status, signature_header,
                    response_status, response_headers_json, response_body,
                    duration_ms, forwarded_to, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req_id,
                    created_at,
                    method.upper(),
                    path,
                    query_string,
                    remote_addr,
                    headers_json,
                    sqlite3.Binary(body),
                    body_size,
                    content_type,
                    signature_status,
                    signature_header,
                    response_status,
                    resp_headers_json,
                    sqlite3.Binary(response_body),
                    duration_ms,
                    forwarded_to,
                    error,
                ),
            )
            seq = int(cur.lastrowid or 0)

            if self.max_rows > 0:
                self._conn.execute(
                    """
                    DELETE FROM requests
                    WHERE seq NOT IN (
                        SELECT seq FROM requests ORDER BY seq DESC LIMIT ?
                    )
                    """,
                    (self.max_rows,),
                )
            self._conn.commit()

        return CapturedRequest(
            id=req_id,
            seq=seq,
            created_at=created_at,
            method=method.upper(),
            path=path,
            query_string=query_string,
            remote_addr=remote_addr,
            headers=list(headers),
            body=body,
            body_size=body_size,
            content_type=content_type,
            signature_status=signature_status,
            signature_header=signature_header,
            response_status=response_status,
            response_headers=list(response_headers),
            response_body=response_body,
            duration_ms=duration_ms,
            forwarded_to=forwarded_to,
            error=error,
        )

    def list(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        method: str | None = None,
        search: str | None = None,
    ) -> list[CapturedRequest]:
        with self._lock:
            if method and search:
                like = f"%{search}%"
                rows = self._conn.execute(
                    "SELECT * FROM requests WHERE method = ? AND "
                    "(path LIKE ? OR query_string LIKE ? OR headers_json LIKE ? OR CAST(body AS TEXT) LIKE ?) "
                    "ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (method.upper(), like, like, like, like, limit, offset),
                ).fetchall()
            elif method:
                rows = self._conn.execute(
                    "SELECT * FROM requests WHERE method = ? ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (method.upper(), limit, offset),
                ).fetchall()
            elif search:
                like = f"%{search}%"
                rows = self._conn.execute(
                    "SELECT * FROM requests WHERE "
                    "(path LIKE ? OR query_string LIKE ? OR headers_json LIKE ? OR CAST(body AS TEXT) LIKE ?) "
                    "ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (like, like, like, like, limit, offset),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM requests ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def _find_row_locked(self, req_id: str) -> sqlite3.Row | None:
        if not req_id:
            return None
        row = self._conn.execute("SELECT * FROM requests WHERE id = ?", (req_id,)).fetchone()
        if row is not None:
            return row

        # Allow short ID prefixes in CLI commands like `hookjar show a3f9`.
        escaped = req_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        matches = self._conn.execute(
            "SELECT * FROM requests WHERE id LIKE ? ESCAPE '\\' ORDER BY seq DESC LIMIT 2",
            (f"{escaped}%",),
        ).fetchall()
        if len(matches) == 1:
            return matches[0]
        return None

    def get(self, req_id: str) -> CapturedRequest | None:
        with self._lock:
            row = self._find_row_locked(req_id)
        return self._row_to_record(row) if row is not None else None

    def delete(self, req_id: str) -> bool:
        with self._lock:
            row = self._find_row_locked(req_id)
            if row is None:
                return False
            cur = self._conn.execute("DELETE FROM requests WHERE id = ?", (row["id"],))
            self._conn.commit()
            return (cur.rowcount or 0) > 0

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM requests").fetchone()
        return int(row[0]) if row else 0

    def stats(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN response_status >= 200 AND response_status < 300 THEN 1 ELSE 0 END) AS s2xx,
                    SUM(CASE WHEN response_status >= 400 AND response_status < 500 THEN 1 ELSE 0 END) AS s4xx,
                    SUM(CASE WHEN response_status >= 500 THEN 1 ELSE 0 END) AS s5xx,
                    AVG(duration_ms) AS avg_ms,
                    SUM(CASE WHEN signature_status = 'verified' THEN 1 ELSE 0 END) AS sig_ok,
                    SUM(CASE WHEN signature_status = 'mismatch' THEN 1 ELSE 0 END) AS sig_bad
                FROM requests
                """
            ).fetchone()
            top_rows = self._conn.execute(
                """
                SELECT path, COUNT(*) AS c
                FROM requests
                GROUP BY path
                ORDER BY c DESC, path ASC
                LIMIT 5
                """
            ).fetchall()
        top_paths = [{"path": str(r["path"]), "count": int(r["c"])} for r in top_rows]
        if row is None:
            return {
                "total": 0,
                "status_2xx": 0,
                "status_4xx": 0,
                "status_5xx": 0,
                "avg_duration_ms": 0.0,
                "verified_signatures": 0,
                "mismatch_signatures": 0,
                "top_paths": top_paths,
            }
        return {
            "total": int(row["total"] or 0),
            "status_2xx": int(row["s2xx"] or 0),
            "status_4xx": int(row["s4xx"] or 0),
            "status_5xx": int(row["s5xx"] or 0),
            "avg_duration_ms": round(float(row["avg_ms"] or 0.0), 2),
            "verified_signatures": int(row["sig_ok"] or 0),
            "mismatch_signatures": int(row["sig_bad"] or 0),
            "top_paths": top_paths,
        }

    def clear(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM requests")
            self._conn.commit()
            return int(cur.rowcount or 0)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> CapturedRequest:
        raw_headers = json.loads(row["headers_json"])
        raw_resp_headers = json.loads(row["response_headers_json"])
        return CapturedRequest(
            id=row["id"],
            seq=row["seq"],
            created_at=row["created_at"],
            method=row["method"],
            path=row["path"],
            query_string=row["query_string"],
            remote_addr=row["remote_addr"],
            headers=[(str(k), str(v)) for k, v in raw_headers],
            body=bytes(row["body"]),
            body_size=row["body_size"],
            content_type=row["content_type"],
            signature_status=row["signature_status"],
            signature_header=row["signature_header"],
            response_status=row["response_status"],
            response_headers=[(str(k), str(v)) for k, v in raw_resp_headers],
            response_body=bytes(row["response_body"]),
            duration_ms=float(row["duration_ms"]),
            forwarded_to=row["forwarded_to"],
            error=row["error"],
        )
