from __future__ import annotations

import difflib
import hashlib
import json
from typing import Any
from urllib.parse import parse_qsl, urlencode

from hookjar.storage import CapturedRequest

_REDACTED = "[REDACTED]"
_SENSITIVE_FIELDS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "api_key",
        "x-auth-token",
        "x-access-token",
        "x-gitlab-token",
        "x-telegram-bot-api-secret-token",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "client_secret",
        "secret_key",
        "private_key",
        "password",
        "passwd",
    }
)


def _is_sensitive_key(name: str) -> bool:
    low = name.strip().lower()
    if low in _SENSITIVE_FIELDS:
        return True
    return any(tok in low for tok in ("secret", "password", "token", "api_key", "apikey"))


def _fallback_redact_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, _REDACTED if _is_sensitive_key(k) else v) for k, v in headers]


def _fallback_redact_query_string(query_string: str) -> str:
    if not query_string:
        return ""
    pairs = parse_qsl(query_string.lstrip("?"), keep_blank_values=True)
    redacted = [(k, _REDACTED if _is_sensitive_key(k) else v) for k, v in pairs]
    return urlencode(redacted)


def _redact_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: (_REDACTED if _is_sensitive_key(str(k)) else _redact_json_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_json_value(item) for item in value]
    return value


def _fallback_redact_body_bytes(raw: bytes, content_type: str = "") -> bytes:
    if not raw:
        return raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    if "json" in content_type.lower() or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            cleaned = _redact_json_value(parsed)
            return json.dumps(cleaned, ensure_ascii=False).encode("utf-8")
        except ValueError:
            pass
    return raw


def _apply_redaction(req: CapturedRequest) -> tuple[list[tuple[str, str]], str, bytes]:
    try:
        from hookjar import security

        headers = security.redact_headers(req.headers)
        query_string = security.redact_query_string(req.query_string)
        try:
            body = security.redact_body_bytes(req.body, content_type=req.content_type)
        except TypeError:
            try:
                body = security.redact_body_bytes(req.body, req.content_type)
            except TypeError:
                body = security.redact_body_bytes(req.body)
        return headers, query_string, body
    except ImportError:
        return (
            _fallback_redact_headers(req.headers),
            _fallback_redact_query_string(req.query_string),
            _fallback_redact_body_bytes(req.body, req.content_type),
        )


def _headers_to_map(headers: list[tuple[str, str]]) -> dict[str, tuple[str, str]]:
    grouped: dict[str, tuple[str, list[str]]] = {}
    for k, v in headers:
        low = k.lower()
        if low in grouped:
            grouped[low][1].append(v)
        else:
            grouped[low] = (k, [v])
    return {low: (display, ", ".join(vals)) for low, (display, vals) in grouped.items()}


def _query_to_map(query_string: str) -> dict[str, tuple[str, str]]:
    if not query_string:
        return {}
    grouped: dict[str, list[str]] = {}
    for k, v in parse_qsl(query_string.lstrip("?"), keep_blank_values=True):
        grouped.setdefault(k, []).append(v)
    return {k: (k, ", ".join(vals)) for k, vals in grouped.items()}


def _diff_kv_maps(
    left_map: dict[str, tuple[str, str]],
    right_map: dict[str, tuple[str, str]],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for key in sorted(set(left_map) | set(right_map)):
        in_left = key in left_map
        in_right = key in right_map
        if in_left and in_right:
            name, left_val = left_map[key]
            _, right_val = right_map[key]
            op = "same" if left_val == right_val else "chg"
            items.append({"op": op, "name": name, "left": left_val, "right": right_val})
        elif in_right:
            name, right_val = right_map[key]
            items.append({"op": "add", "name": name, "left": None, "right": right_val})
        else:
            name, left_val = left_map[key]
            items.append({"op": "del", "name": name, "left": left_val, "right": None})
    return items


def _try_parse_json_text(raw: bytes) -> tuple[bool, bool, Any, str | None]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, False, None, None
    if not text.strip():
        return True, False, None, text
    try:
        return True, True, json.loads(text), text
    except ValueError:
        return True, False, None, text


def _binary_summary(raw: bytes) -> list[str]:
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return [f"<binary {len(raw)} bytes, sha256={digest}>"]


def _render_bodies_for_diff(left_body: bytes, right_body: bytes) -> tuple[list[str], list[str], bool]:
    left_utf8, left_is_json, left_json, left_text = _try_parse_json_text(left_body)
    right_utf8, right_is_json, right_json, right_text = _try_parse_json_text(right_body)

    both_json = left_utf8 and right_utf8 and left_is_json and right_is_json
    if both_json:
        left_lines = json.dumps(left_json, indent=2, sort_keys=True, ensure_ascii=False).splitlines()
        right_lines = json.dumps(right_json, indent=2, sort_keys=True, ensure_ascii=False).splitlines()
        return left_lines, right_lines, True

    left_lines = left_text.splitlines() if left_utf8 and left_text is not None else _binary_summary(left_body)
    right_lines = right_text.splitlines() if right_utf8 and right_text is not None else _binary_summary(right_body)
    return left_lines, right_lines, False


def _classify_diff_line(line: str) -> dict[str, str]:
    if line.startswith(("---", "+++", "@@")):
        kind = "hdr"
    elif line.startswith("+"):
        kind = "add"
    elif line.startswith("-"):
        kind = "del"
    else:
        kind = "ctx"
    return {"type": kind, "text": line}


def diff_requests(
    left: CapturedRequest,
    right: CapturedRequest,
    *,
    redact: bool = False,
) -> dict[str, Any]:
    """Compare two captured requests across metadata, headers, query params, and body."""
    if redact:
        left_headers, left_qs, left_body = _apply_redaction(left)
        right_headers, right_qs, right_body = _apply_redaction(right)
    else:
        left_headers, left_qs, left_body = left.headers, left.query_string, left.body
        right_headers, right_qs, right_body = right.headers, right.query_string, right.body

    headers_diff = _diff_kv_maps(_headers_to_map(left_headers), _headers_to_map(right_headers))
    query_diff = _diff_kv_maps(_query_to_map(left_qs), _query_to_map(right_qs))

    left_lines, right_lines, both_json = _render_bodies_for_diff(left_body, right_body)
    raw_unified = difflib.unified_diff(
        left_lines,
        right_lines,
        fromfile=f"left/{left.id}",
        tofile=f"right/{right.id}",
        lineterm="",
    )
    body_diff = [_classify_diff_line(line) for line in raw_unified]

    same_body = (left_lines == right_lines) if both_json else (left_body == right_body)

    return {
        "left": {
            "id": left.id,
            "seq": left.seq,
            "method": left.method,
            "path": left.path,
            "query_string": left_qs,
            "response_status": left.response_status,
        },
        "right": {
            "id": right.id,
            "seq": right.seq,
            "method": right.method,
            "path": right.path,
            "query_string": right_qs,
            "response_status": right.response_status,
        },
        "summary": {
            "same_method": left.method == right.method,
            "same_path": left.path == right.path,
            "same_status": left.response_status == right.response_status,
            "same_body": same_body,
        },
        "headers_diff": headers_diff,
        "query_diff": query_diff,
        "body_diff": body_diff,
    }


def _format_kv_section(title: str, entries: list[dict[str, Any]]) -> list[str]:
    lines = [f"{title}:"]
    changed = [item for item in entries if item.get("op") != "same"]
    if not changed:
        lines.append("  (no differences)")
        return lines

    for item in changed:
        op = item["op"]
        name = item["name"]
        if op == "add":
            lines.append(f"  + {name}: {item['right']}")
        elif op == "del":
            lines.append(f"  - {name}: {item['left']}")
        else:
            lines.append(f"  ~ {name}: {item['left']} -> {item['right']}")
    return lines


def format_diff_text(diff_data: dict[str, Any]) -> str:
    lines: list[str] = []

    left_meta = diff_data.get("left")
    right_meta = diff_data.get("right")
    if isinstance(left_meta, dict) and isinstance(right_meta, dict):
        lines.append(
            f"Left : {left_meta.get('id', '?')} {left_meta.get('method', '')} "
            f"{left_meta.get('path', '')} -> {left_meta.get('response_status', '')}"
        )
        lines.append(
            f"Right: {right_meta.get('id', '?')} {right_meta.get('method', '')} "
            f"{right_meta.get('path', '')} -> {right_meta.get('response_status', '')}"
        )

    summary = diff_data.get("summary", {})
    flags = [
        f"method={'same' if summary.get('same_method') else 'diff'}",
        f"path={'same' if summary.get('same_path') else 'diff'}",
        f"status={'same' if summary.get('same_status') else 'diff'}",
        f"body={'same' if summary.get('same_body') else 'diff'}",
    ]
    lines.append("Summary: " + ", ".join(flags))

    lines.append("")
    lines.extend(_format_kv_section("Headers", diff_data.get("headers_diff", [])))
    lines.append("")
    lines.extend(_format_kv_section("Query", diff_data.get("query_diff", [])))
    lines.append("")
    lines.append("Body:")
    body_diff = diff_data.get("body_diff", [])
    if not body_diff:
        lines.append("  (no differences)")
    else:
        for entry in body_diff:
            lines.append(f"  {entry.get('text', '')}")

    return "\n".join(lines)
