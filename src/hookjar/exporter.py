from __future__ import annotations

import base64
import json
from dataclasses import replace
from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from hookjar import __version__
from hookjar.storage import CapturedRequest


def _find_header(headers: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return ""


def _headers_byte_size(headers: list[tuple[str, str]]) -> int:
    return sum(len(f"{k}: {v}\r\n".encode("utf-8")) for k, v in headers)


def _load_redactors():
    try:
        from hookjar import security

        return security.redact_headers, security.redact_query_string, security.redact_body_bytes
    except ImportError:
        from hookjar.diffing import (
            _fallback_redact_body_bytes,
            _fallback_redact_headers,
            _fallback_redact_query_string,
        )

        return _fallback_redact_headers, _fallback_redact_query_string, _fallback_redact_body_bytes


def _redact_body_compat(redact_body_fn: Any, raw: bytes, content_type: str) -> bytes:
    try:
        return redact_body_fn(raw, content_type=content_type)
    except TypeError:
        try:
            return redact_body_fn(raw, content_type)
        except TypeError:
            return redact_body_fn(raw)


def _redact_record(req: CapturedRequest) -> CapturedRequest:
    redact_headers, redact_query_string, redact_body_bytes = _load_redactors()

    req_headers = redact_headers(req.headers)
    resp_headers = redact_headers(req.response_headers)
    query_string = redact_query_string(req.query_string)
    req_body = _redact_body_compat(redact_body_bytes, req.body, req.content_type)
    resp_ct = _find_header(resp_headers, "content-type")
    resp_body = _redact_body_compat(redact_body_bytes, req.response_body, resp_ct)

    forwarded_to = req.forwarded_to
    if forwarded_to and "?" in forwarded_to:
        parts = urlsplit(forwarded_to)
        forwarded_to = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, redact_query_string(parts.query), parts.fragment)
        )

    return replace(
        req,
        headers=req_headers,
        query_string=query_string,
        body=req_body,
        body_size=len(req_body),
        response_headers=resp_headers,
        response_body=resp_body,
        forwarded_to=forwarded_to,
    )


def _build_request_url(req: CapturedRequest) -> str:
    host = _find_header(req.headers, "host").strip() or "127.0.0.1:4040"
    proto = _find_header(req.headers, "x-forwarded-proto").strip().lower()
    scheme = proto if proto in ("http", "https") else "http"
    path = req.path if req.path.startswith("/") else f"/{req.path}"
    base = f"{scheme}://{host}{path}"
    return f"{base}?{req.query_string}" if req.query_string else base


def _encode_har_text(raw: bytes) -> tuple[str, bool]:
    try:
        return raw.decode("utf-8"), False
    except UnicodeDecodeError:
        return base64.b64encode(raw).decode("ascii"), True


def _record_to_har_entry(req: CapturedRequest) -> dict[str, Any]:
    query_items = (
        [{"name": k, "value": v} for k, v in parse_qsl(req.query_string.lstrip("?"), keep_blank_values=True)]
        if req.query_string
        else []
    )
    request_obj: dict[str, Any] = {
        "method": req.method,
        "url": _build_request_url(req),
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": [{"name": k, "value": v} for k, v in req.headers],
        "queryString": query_items,
        "headersSize": _headers_byte_size(req.headers),
        "bodySize": len(req.body),
    }
    if req.body:
        post_text, _ = _encode_har_text(req.body)
        request_obj["postData"] = {
            "mimeType": req.content_type or "application/octet-stream",
            "text": post_text,
        }

    try:
        status_text = HTTPStatus(req.response_status).phrase
    except ValueError:
        status_text = ""

    resp_ct = _find_header(req.response_headers, "content-type")
    if not req.response_body:
        content_obj: dict[str, Any] = {
            "size": 0,
            "mimeType": resp_ct or "text/plain",
            "text": "",
        }
    else:
        resp_text, is_binary = _encode_har_text(req.response_body)
        content_obj = {
            "size": len(req.response_body),
            "mimeType": resp_ct or ("application/octet-stream" if is_binary else "text/plain"),
            "text": resp_text,
        }
        if is_binary:
            content_obj["encoding"] = "base64"

    response_obj: dict[str, Any] = {
        "status": req.response_status,
        "statusText": status_text,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": [{"name": k, "value": v} for k, v in req.response_headers],
        "content": content_obj,
        "redirectURL": _find_header(req.response_headers, "location"),
        "headersSize": _headers_byte_size(req.response_headers),
        "bodySize": len(req.response_body),
    }

    elapsed = round(max(0.0, req.duration_ms), 2)
    return {
        "startedDateTime": req.created_at,
        "time": elapsed,
        "request": request_obj,
        "response": response_obj,
        "cache": {},
        "timings": {
            "send": 0,
            "wait": elapsed,
            "receive": 0,
        },
    }


def export_requests(
    records: list[CapturedRequest],
    *,
    fmt: str = "json",
    redact: bool = True,
) -> tuple[bytes, str, str]:
    """Export captured requests as JSON, NDJSON, or HAR 1.2 bytes."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in ("json", "ndjson", "har"):
        raise ValueError(f"Unsupported export format {fmt!r}; expected one of: json, ndjson, har")

    prepared = [_redact_record(r) for r in records] if redact else list(records)

    if norm_fmt == "json":
        payload = json.dumps([r.to_detail_dict() for r in prepared], indent=2, ensure_ascii=False).encode("utf-8")
        return payload, "application/json; charset=utf-8", "hookjar-export.json"

    if norm_fmt == "ndjson":
        lines = [
            json.dumps(r.to_detail_dict(), ensure_ascii=False, separators=(",", ":"))
            for r in prepared
        ]
        body = ("\n".join(lines) + "\n") if lines else ""
        return body.encode("utf-8"), "application/x-ndjson; charset=utf-8", "hookjar-export.ndjson"

    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {
                "name": "hookjar",
                "version": __version__,
            },
            "entries": [_record_to_har_entry(r) for r in prepared],
        }
    }
    payload = json.dumps(har_doc, indent=2, ensure_ascii=False).encode("utf-8")
    return payload, "application/json; charset=utf-8", "hookjar-export.har"
