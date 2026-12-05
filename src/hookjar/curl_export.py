from __future__ import annotations

import shlex

from hookjar.security import redact_body_bytes, redact_headers, redact_query_string
from hookjar.storage import CapturedRequest

SKIP_CURL_HEADERS = frozenset({"host", "content-length", "connection"})


def to_curl(req: CapturedRequest, base_url: str = "http://127.0.0.1:4040", *, redact: bool = False) -> str:
    query = redact_query_string(req.query_string) if redact else req.query_string
    headers = redact_headers(req.headers) if redact else req.headers
    body = redact_body_bytes(req.body, req.content_type) if redact else req.body

    target = f"{base_url.rstrip('/')}{req.path}"
    if query:
        target = f"{target}?{query}"

    lines = [f"curl -X {shlex.quote(req.method)} {shlex.quote(target)}"]

    for k, v in headers:
        if k.lower() in SKIP_CURL_HEADERS:
            continue
        lines.append(f"-H {shlex.quote(f'{k}: {v}')}")

    if body:
        try:
            text = body.decode("utf-8")
            lines.append(f"--data-raw {shlex.quote(text)}")
        except UnicodeDecodeError:
            lines.append(f"--data-binary @payload-{req.id}.bin")

    return " \\\n  ".join(lines)
