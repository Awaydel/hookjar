from __future__ import annotations

import http.client
import json
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from hookjar.security import sanitize_headers, validate_target_url

# RFC 7230 hop-by-hop headers plus Host/Content-Length (recomputed by http.client).
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


@dataclass(slots=True)
class ForwardResult:
    target_url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    duration_ms: float
    error: str | None = None


def build_target_url(
    base_url: str,
    captured_path: str,
    query_string: str,
    *,
    exact_path: bool = False,
    allow_private: bool = True,
    allow_metadata: bool = False,
    target_allowlist: list[str] | None = None,
) -> str:
    cleaned_base = validate_target_url(
        base_url,
        allow_private=allow_private,
        allow_metadata=allow_metadata,
        allowlist=target_allowlist,
    )
    if any(ch in captured_path for ch in ("\r", "\n", "\x00")) or any(
        ch in query_string for ch in ("\r", "\n", "\x00")
    ):
        raise ValueError("Target path or query contains invalid control characters")

    parsed = urlsplit(cleaned_base)
    base_path = parsed.path.rstrip("/")
    if exact_path and base_path:
        final_path = parsed.path
    else:
        suffix = captured_path if captured_path.startswith("/") else f"/{captured_path}"
        final_path = f"{base_path}{suffix}" if base_path else suffix

    final_query = parsed.query if (exact_path and parsed.query) else query_string
    rebuilt = f"{parsed.scheme}://{parsed.netloc}{final_path}"
    if final_query:
        rebuilt = f"{rebuilt}?{final_query}"

    return validate_target_url(
        rebuilt,
        allow_private=allow_private,
        allow_metadata=allow_metadata,
        allowlist=target_allowlist,
    )


def forward_request(
    *,
    target_base_url: str,
    method: str,
    path: str,
    query_string: str,
    headers: list[tuple[str, str]],
    body: bytes,
    timeout: float = 15.0,
    exact_path: bool = False,
    is_replay: bool = False,
    allow_private: bool = True,
    allow_metadata: bool = False,
    target_allowlist: list[str] | None = None,
    max_response_bytes: int = 10 * 1024 * 1024,
) -> ForwardResult:
    if max_response_bytes < 0:
        raise ValueError("max_response_bytes must be non-negative")

    clean_method = method.strip().upper()
    if not clean_method or any(ch in clean_method for ch in (" ", "\t", "\r", "\n", "\x00")):
        raise ValueError(f"Invalid HTTP method: {method!r}")

    target_url = build_target_url(
        target_base_url,
        path,
        query_string,
        exact_path=exact_path,
        allow_private=allow_private,
        allow_metadata=allow_metadata,
        target_allowlist=target_allowlist,
    )
    parsed = urlsplit(target_url)
    request_target = parsed.path or "/"
    if parsed.query:
        request_target = f"{request_target}?{parsed.query}"

    filtered = [
        (k, v)
        for k, v in headers
        if k.strip().lower() not in HOP_BY_HOP_HEADERS
    ]
    if is_replay:
        filtered.append(("X-Hookjar-Replay", "true"))

    outgoing: dict[str, str] = {}
    for k, v in sanitize_headers(filtered):
        outgoing[k] = v

    started = time.perf_counter()
    conn: http.client.HTTPConnection | None = None
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(parsed.netloc, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parsed.netloc, timeout=timeout)

        conn.request(clean_method, request_target, body=body if body else None, headers=outgoing)
        resp = conn.getresponse()
        resp_body = resp.read(max_response_bytes + 1)
        if len(resp_body) > max_response_bytes:
            elapsed = (time.perf_counter() - started) * 1000.0
            error_msg = "upstream response exceeded max size"
            return ForwardResult(
                target_url=target_url,
                status=502,
                headers=[("Content-Type", "application/json; charset=utf-8")],
                body=json.dumps({"error": error_msg}, ensure_ascii=False).encode("utf-8"),
                duration_ms=elapsed,
                error=error_msg,
            )

        resp_headers = sanitize_headers(
            [
                (k, v)
                for k, v in resp.getheaders()
                if k.strip().lower() not in HOP_BY_HOP_HEADERS
            ]
        )
        elapsed = (time.perf_counter() - started) * 1000.0
        return ForwardResult(
            target_url=target_url,
            status=resp.status,
            headers=resp_headers,
            body=resp_body,
            duration_ms=elapsed,
        )
    except Exception as exc:
        elapsed = (time.perf_counter() - started) * 1000.0
        return ForwardResult(
            target_url=target_url,
            status=502,
            headers=[("Content-Type", "application/json; charset=utf-8")],
            body=json.dumps(
                {"error": "upstream request failed", "detail": str(exc)},
                ensure_ascii=False,
            ).encode("utf-8"),
            duration_ms=elapsed,
            error=str(exc),
        )
    finally:
        if conn is not None:
            conn.close()
